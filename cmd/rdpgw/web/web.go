package web

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/maphash"
	"html/template"
	"log"
	rnd "math/rand"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/andrewheberle/rdpsign"
	"github.com/bolkedebruin/rdpgw/cmd/rdpgw/clientip"
	"github.com/bolkedebruin/rdpgw/cmd/rdpgw/identity"
	"github.com/bolkedebruin/rdpgw/cmd/rdpgw/rdp"
	"github.com/bolkedebruin/rdpgw/cmd/rdpgw/security"
)

type TokenGeneratorFunc func(context.Context, string, string) (string, error)
type UserTokenGeneratorFunc func(context.Context, string) (string, error)
type QueryInfoFunc func(context.Context, string, string) (string, error)

type Config struct {
	PAATokenGenerator  TokenGeneratorFunc
	UserTokenGenerator UserTokenGeneratorFunc
	QueryInfo          QueryInfoFunc
	QueryTokenIssuer   string
	EnableUserToken    bool
	Hosts              []string
	HostSelection      string
	GatewayAddress     *url.URL
	// GatewayAddressIPv4 and GatewayAddressIPv6, when set, replace
	// GatewayAddress in rdp files downloaded over that address family
	GatewayAddressIPv4 *url.URL
	GatewayAddressIPv6 *url.URL
	RdpOpts            RdpOpts
	TemplateFile       string
	RdpSigningCert     string
	RdpSigningKey      string
	TemplatesPath      string
	// AllowedDestinationPorts gates which TCP ports the `any` host-selection
	// mode may forward to. Empty defaults to {3389}. Ignored for
	// roundrobin / signed / unsigned where the operator already curates the
	// hosts list.
	AllowedDestinationPorts []int
	// AllowPrivateDestinations, when true, lets `any` mode forward to
	// loopback / RFC1918 / link-local / IPv6 ULA destinations. Default
	// false: only globally-routable addresses are accepted. Operators that
	// genuinely need to reach private destinations from `any` must opt in.
	AllowPrivateDestinations bool
}

// WebConfig represents the web interface configuration
type WebConfig struct {
	Branding struct {
		Title     string `json:"title"`
		Logo      string `json:"logo"`
		PageTitle string `json:"page_title"`
	} `json:"branding"`
	Messages struct {
		SelectServer string `json:"select_server"`
		Preparing    string `json:"preparing"`
	} `json:"messages"`
	UI struct {
		AutoSelectDefault bool `json:"auto_select_default"`
	} `json:"ui"`
}

type RdpOpts struct {
	UsernameTemplate string
	SplitUserDomain  bool
	NoUsername       bool
	// OverridableRdpKeys is the operator-supplied allow-list of RDP setting
	// keys that the /connect endpoint may override from URL query parameters.
	// Empty (the default) disables URL-based RDP overrides entirely. Each
	// entry is matched against the rdp struct tag of an RdpSettings field
	// after normalization (lowercase, no whitespace), so "use multimon",
	// "Use Multimon" and "usemultimon" are equivalent.
	OverridableRdpKeys []string
}

type Handler struct {
	paaTokenGenerator  TokenGeneratorFunc
	enableUserToken    bool
	userTokenGenerator UserTokenGeneratorFunc
	queryInfo          QueryInfoFunc
	queryTokenIssuer   string
	gatewayAddress     *url.URL
	gatewayAddressIPv4 *url.URL
	gatewayAddressIPv6 *url.URL
	hosts              []string
	hostSelection      string
	rdpOpts            RdpOpts
	rdpDefaults        string
	rdpSigner          *rdpsign.Signer
	templatesPath      string
	webConfig          *WebConfig
	htmlTemplate       *template.Template
	destPolicy         security.DestinationPolicy
}

func (c *Config) NewHandler() *Handler {
	if len(c.Hosts) < 1 {
		log.Fatal("Not enough hosts to connect to specified")
	}

	handler := &Handler{
		paaTokenGenerator:  c.PAATokenGenerator,
		enableUserToken:    c.EnableUserToken,
		userTokenGenerator: c.UserTokenGenerator,
		queryInfo:          c.QueryInfo,
		queryTokenIssuer:   c.QueryTokenIssuer,
		gatewayAddress:     c.GatewayAddress,
		gatewayAddressIPv4: c.GatewayAddressIPv4,
		gatewayAddressIPv6: c.GatewayAddressIPv6,
		hosts:              c.Hosts,
		hostSelection:      c.HostSelection,
		rdpOpts:            c.RdpOpts,
		rdpDefaults:        c.TemplateFile,
		templatesPath:      c.TemplatesPath,
		destPolicy:         security.NewDestinationPolicy(c.AllowedDestinationPorts, c.AllowPrivateDestinations),
	}

	// set up RDP signer if config values are set
	if c.RdpSigningCert != "" && c.RdpSigningKey != "" {
		signer, err := rdpsign.New(c.RdpSigningCert, c.RdpSigningKey)
		if err != nil {
			log.Fatal("Could not set up RDP signer", err)
		}

		handler.rdpSigner = signer
	}

	// Set up templates path
	if handler.templatesPath == "" {
		handler.templatesPath = "./templates"
	}

	// Load web configuration
	handler.loadWebConfig()

	// Load HTML template
	handler.loadHTMLTemplate()

	return handler
}

// loadWebConfig sets up the web interface configuration with defaults
func (h *Handler) loadWebConfig() {
	// Set defaults - these can be overridden by the main config system later
	h.webConfig = &WebConfig{}
	h.webConfig.Branding.Title = "RDP Gateway"
	h.webConfig.Branding.Logo = "RDP Gateway"
	h.webConfig.Branding.PageTitle = "Select a Server to Connect"
	h.webConfig.Messages.SelectServer = "Select a server to connect"
	h.webConfig.Messages.Preparing = "Preparing your connection..."
	h.webConfig.UI.AutoSelectDefault = true
}

// loadHTMLTemplate loads the HTML template
func (h *Handler) loadHTMLTemplate() {
	templatePath := filepath.Join(h.templatesPath, "index.html")

	tmpl, err := template.ParseFiles(templatePath)
	if err != nil {
		log.Printf("Warning: Failed to load HTML template %s: %v", templatePath, err)
		log.Printf("Using embedded fallback template")
		h.htmlTemplate = template.Must(template.New("index").Parse(fallbackHTMLTemplate))
	} else {
		h.htmlTemplate = tmpl
		log.Printf("Loaded HTML template from %s", templatePath)
	}
}

// ServeStaticFile serves static files from the templates directory
func (h *Handler) ServeStaticFile(filename string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		filePath := filepath.Join(h.templatesPath, filename)

		// Check if file exists
		if _, err := os.Stat(filePath); os.IsNotExist(err) {
			http.NotFound(w, r)
			return
		}

		// Set appropriate content type
		switch filepath.Ext(filename) {
		case ".css":
			w.Header().Set("Content-Type", "text/css")
		case ".js":
			w.Header().Set("Content-Type", "application/javascript")
		case ".svg":
			w.Header().Set("Content-Type", "image/svg+xml")
		case ".png":
			w.Header().Set("Content-Type", "image/png")
		case ".jpg", ".jpeg":
			w.Header().Set("Content-Type", "image/jpeg")
		default:
			// Check if it's one of our logo files without extension
			if filename == "logo.png" || filename == "logo_light_background.png" || filename == "logo_dark_background.png" {
				w.Header().Set("Content-Type", "image/png")
			}
		}

		// Enable caching for static files
		w.Header().Set("Cache-Control", "public, max-age=3600")

		http.ServeFile(w, r, filePath)
	}
}

// ServeAssetFile serves asset files from the assets directory
func (h *Handler) ServeAssetFile(filename string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var filePath string

		// Try multiple possible locations for assets
		possiblePaths := []string{
			// Docker container paths
			"./assets/" + filename,
			"/app/assets/" + filename,
			"/opt/rdpgw/assets/" + filename,
			// Development paths
			filepath.Join("assets", filename),
		}

		// Add icon.svg to the check as well
		if filename == "icon.svg" {
			possiblePaths = append(possiblePaths, "./icon.svg", "/app/icon.svg", "/opt/rdpgw/icon.svg")
		}

		// If we have templates path, try relative to it
		if h.templatesPath != "" {
			templatesDir, err := filepath.Abs(h.templatesPath)
			if err == nil {
				// Navigate up from templates to find assets
				currentDir := templatesDir
				for i := 0; i < 5; i++ {
					parentDir := filepath.Dir(currentDir)
					if parentDir == currentDir {
						break
					}
					possiblePaths = append(possiblePaths, filepath.Join(parentDir, "assets", filename))
					currentDir = parentDir
				}
			}
		}

		// Test each possible path
		for _, testPath := range possiblePaths {
			if _, err := os.Stat(testPath); err == nil {
				filePath = testPath
				break
			}
		}

		if filePath == "" {
			log.Printf("Asset file not found: %s. Tried paths: %v", filename, possiblePaths)
			http.NotFound(w, r)
			return
		}

		// Check if file exists
		if _, err := os.Stat(filePath); os.IsNotExist(err) {
			http.NotFound(w, r)
			return
		}

		// Set appropriate content type
		switch filepath.Ext(filename) {
		case ".svg":
			w.Header().Set("Content-Type", "image/svg+xml")
		case ".png":
			w.Header().Set("Content-Type", "image/png")
		case ".jpg", ".jpeg":
			w.Header().Set("Content-Type", "image/jpeg")
		default:
			// Check if it's one of our asset files without extension
			if filename == "logo_light_background.png" || filename == "logo_dark_background.png" || filename == "connect.svg" {
				if filepath.Ext(filename) == ".png" || filename == "logo_light_background.png" || filename == "logo_dark_background.png" {
					w.Header().Set("Content-Type", "image/png")
				} else {
					w.Header().Set("Content-Type", "image/svg+xml")
				}
			}
		}

		// Enable caching for asset files
		w.Header().Set("Cache-Control", "public, max-age=3600")

		http.ServeFile(w, r, filePath)
	}
}

// fallbackHTMLTemplate is used when external template file is not available.
// It repeats the colour tokens of templates/style.css. A test checks that the values match.
const fallbackHTMLTemplate = `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{{.Title}}</title>
    <style>
        :root {
            color-scheme: light dark;
            --background: oklch(1 0 0);
            --foreground: oklch(0.2 0 0);
            --muted-foreground: oklch(0.45 0 0);
            --separator: oklch(0.9 0 0);
            --hover: oklch(0.96 0 0);
            --accent: oklch(0.5 0.19 258);
            --destructive: oklch(0.5 0.2 27);
        }
        @media (prefers-color-scheme: dark) {
            :root {
                --background: oklch(0.18 0 0);
                --foreground: oklch(0.96 0 0);
                --muted-foreground: oklch(0.72 0 0);
                --separator: oklch(0.3 0 0);
                --hover: oklch(0.23 0 0);
                --accent: oklch(0.72 0.14 255);
                --destructive: oklch(0.75 0.17 25);
            }
        }
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; line-height: 1.4;
               background: var(--background); color: var(--foreground); }
        main { max-width: 40rem; margin: 0 auto; padding: 2rem 1rem; }
        h1 { font-size: 1.5rem; margin-bottom: 1.5rem; }
        #error { border-left: 4px solid var(--destructive); padding: 0.5rem 1rem; margin-bottom: 1.5rem; }
        ul { list-style: none; border-bottom: 1px solid var(--separator); }
        li { border-top: 1px solid var(--separator); }
        button { width: 100%; min-height: 2.75rem; padding: 0.5rem 1rem; display: flex; justify-content: space-between;
                 align-items: center; gap: 1rem; background: transparent; color: inherit; border: 0; font: inherit;
                 text-align: left; cursor: pointer; }
        button:hover { background: var(--hover); }
        button:focus-visible { outline: 2px solid var(--accent); outline-offset: -2px; }
        .name { overflow-wrap: anywhere; }
        .action { flex-shrink: 0; color: var(--accent); font-weight: 600; }
    </style>
</head>
<body>
    <main>
        <h1>{{.PageTitle}}</h1>
        <div id="error" role="alert" hidden></div>
        <ul id="hostList"></ul>
    </main>
    <script>
        // Minimal page. Text from the host list is set with textContent and never as HTML.
        function showError(message) {
            const error = document.getElementById('error');
            error.textContent = message;
            error.hidden = false;
        }
        function displayName(value) {
            const match = /^(\[[^\]]+\]|[^:]+):(\d+)$/.exec(value || '');
            if (!match) return value || '';
            return match[2] === '3389' ? match[1] : match[1] + ':' + match[2];
        }
        async function loadServers() {
            try {
                const response = await fetch('/api/v1/hosts');
                if (!response.ok) throw new Error(response.status);
                const servers = await response.json();
                const list = document.getElementById('hostList');
                list.replaceChildren();
                servers.forEach(server => {
                    const item = document.createElement('li');
                    const button = document.createElement('button');
                    button.type = 'button';
                    const name = document.createElement('span');
                    name.className = 'name';
                    name.textContent = displayName(server.name);
                    const action = document.createElement('span');
                    action.className = 'action';
                    action.textContent = 'Connect';
                    button.append(name, action);
                    button.onclick = () => connectToServer(server);
                    item.appendChild(button);
                    list.appendChild(item);
                });
            } catch (err) {
                showError('Failed to load available servers');
            }
        }
        function connectToServer(server) {
            let url = '/connect';
            if (server.address) url += '?host=' + encodeURIComponent(server.address);
            window.location.href = url;
        }
        document.addEventListener('DOMContentLoaded', loadServers);
    </script>
</body>
</html>`

func (h *Handler) selectRandomHost() string {
	r := rnd.New(rnd.NewSource(int64(new(maphash.Hash).Sum64())))
	host := h.hosts[r.Intn(len(h.hosts))]
	return host
}

func (h *Handler) getHost(ctx context.Context, u *url.URL) (string, error) {
	switch h.hostSelection {
	case "roundrobin":
		return h.selectRandomHost(), nil
	case "signed":
		hosts, ok := u.Query()["host"]
		if !ok {
			return "", errors.New("invalid query parameter")
		}
		host, err := h.queryInfo(ctx, hosts[0], h.queryTokenIssuer)
		if err != nil {
			return "", err
		}
		found := false
		for _, check := range h.hosts {
			if check == host {
				found = true
				break
			}
		}
		if !found {
			log.Printf("Invalid host %s specified in token", hosts[0])
			return "", errors.New("invalid host specified in query token")
		}
		return host, nil
	case "unsigned":
		hosts, ok := u.Query()["host"]
		if !ok {
			return "", errors.New("invalid query parameter")
		}
		var username string
		if id := identity.FromCtx(ctx); id != nil {
			username = id.UserName()
		}
		for _, check := range h.hosts {
			// the web interface sends the entry as configured
			if check == hosts[0] {
				return hosts[0], nil
			}
			// other callers send it with the username filled in
			if username != "" && strings.Replace(check, "{{ preferred_username }}", username, 1) == hosts[0] {
				return hosts[0], nil
			}
		}
		// not found
		log.Printf("Invalid host %s specified in client request", hosts[0])
		return "", errors.New("invalid host specified in query parameter")
	case "any":
		hosts, ok := u.Query()["host"]
		if !ok {
			return "", errors.New("invalid query parameter")
		}
		if err := h.destPolicy.Allow(hosts[0]); err != nil {
			log.Printf("rejecting `any` destination %q: %s", hosts[0], err)
			return "", fmt.Errorf("destination not allowed: %s", err)
		}
		return hosts[0], nil
	default:
		return h.selectRandomHost(), nil
	}
}

// gatewayHostFor returns the gateway host for the rdp file of a client.
// The PAA token is bound to the address that downloads the file
// (Security.VerifyClientIp). A dual-stack client can download over IPv6
// and then connect over IPv4, which the gateway refuses. A gateway name
// for the download family keeps the client on that family.
func (h *Handler) gatewayHostFor(clientIp string) string {
	switch clientip.FamilyOf(clientIp) {
	case clientip.IPv4:
		if h.gatewayAddressIPv4 != nil {
			return h.gatewayAddressIPv4.Host
		}
	case clientip.IPv6:
		if h.gatewayAddressIPv6 != nil {
			return h.gatewayAddressIPv6.Host
		}
	}
	return h.gatewayAddress.Host
}

func (h *Handler) HandleDownload(w http.ResponseWriter, r *http.Request) {
	id := identity.FromRequestCtx(r)
	ctx := r.Context()

	opts := h.rdpOpts

	if !id.Authenticated() {
		log.Printf("unauthenticated user %s", id.UserName())
		http.Error(w, errors.New("cannot find session or user").Error(), http.StatusInternalServerError)
		return
	}

	// determine host to connect to
	host, err := h.getHost(ctx, r.URL)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	host = strings.Replace(host, "{{ preferred_username }}", id.UserName(), 1)

	// split the username into user and domain
	var user = id.UserName()
	var domain = ""
	if opts.SplitUserDomain {
		creds := strings.SplitN(id.UserName(), "@", 2)
		user = creds[0]
		if len(creds) > 1 {
			domain = creds[1]
		}
	}

	render := user
	if opts.UsernameTemplate != "" {
		render = fmt.Sprint(h.rdpOpts.UsernameTemplate)
		render = strings.Replace(render, "{{ username }}", user, 1)
		if h.rdpOpts.UsernameTemplate == render {
			log.Printf("Invalid username template. %s == %s", h.rdpOpts.UsernameTemplate, user)
			http.Error(w, errors.New("invalid server configuration").Error(), http.StatusInternalServerError)
			return
		}
	}

	token, err := h.paaTokenGenerator(ctx, user, host)
	if err != nil {
		log.Printf("Cannot generate PAA token for user %s due to %s", user, err)
		http.Error(w, errors.New("unable to generate gateway credentials").Error(), http.StatusInternalServerError)
		return
	}

	if h.enableUserToken {
		userToken, err := h.userTokenGenerator(ctx, user)
		if err != nil {
			log.Printf("Cannot generate token for user %s due to %s", user, err)
			http.Error(w, errors.New("unable to generate gateway credentials").Error(), http.StatusInternalServerError)
			return
		}
		render = strings.Replace(render, "{{ token }}", userToken, 1)
	}

	// authenticated
	seed := make([]byte, 16)
	_, err = rand.Read(seed)
	if err != nil {
		log.Printf("Cannot generate random seed due to %s", err)
		http.Error(w, errors.New("unable to generate random sequence").Error(), http.StatusInternalServerError)
		return
	}
	fn := hex.EncodeToString(seed) + ".rdp"

	w.Header().Set("Content-Disposition", "attachment; filename="+fn)
	w.Header().Set("Content-Type", "application/x-rdp")

	var d *rdp.Builder
	if h.rdpDefaults == "" {
		d = rdp.NewBuilder()
	} else {
		d, err = rdp.NewBuilderFromFile(h.rdpDefaults)
		if err != nil {
			log.Printf("Cannot load RDP template file %s due to %s", h.rdpDefaults, err)
			http.Error(w, errors.New("unable to load RDP template").Error(), http.StatusInternalServerError)
			return
		}
	}

	// Apply URL-driven RDP option overrides (e.g. ?usemultimon=1) before
	// the server-controlled fields below, so authoritative gateway/auth
	// settings always win regardless of what an operator put on the
	// allow-list.
	if err := d.ApplyOverrides(r.URL.Query(), h.rdpOpts.OverridableRdpKeys); err != nil {
		log.Printf("rejected rdp override for user %s: %s", id.UserName(), err)
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	if !h.rdpOpts.NoUsername {
		d.Settings.Username = render
		if domain != "" {
			d.Settings.Domain = domain
		}
	}
	d.Settings.FullAddress = host
	clientIp, _ := id.GetAttribute(identity.AttrClientIp).(string)
	d.Settings.GatewayHostname = h.gatewayHostFor(clientIp)
	d.Settings.GatewayCredentialsSource = rdp.SourceCookie
	d.Settings.GatewayAccessToken = token
	d.Settings.GatewayCredentialMethod = 1
	d.Settings.GatewayUsageMethod = 1

	// no rdp siging so return as-is
	if h.rdpSigner == nil {
		http.ServeContent(w, r, fn, time.Now(), strings.NewReader(d.String()))
		return
	}

	// get rdp content
	rdpContent := d.String()

	// sign rdp content
	signedContent, err := h.rdpSigner.Sign(rdpContent)
	if err != nil {
		log.Printf("Could not sign RDP file due to %s", err)
		http.Error(w, errors.New("could not sign RDP file").Error(), http.StatusInternalServerError)
		return
	}

	// return signd rdp file
	http.ServeContent(w, r, fn, time.Now(), bytes.NewReader(signedContent))
}

// Host represents a host available for connection
type Host struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Address     string `json:"address"`
	Description string `json:"description"`
	IsDefault   bool   `json:"isDefault"`
}

// UserInfo represents the current authenticated user
type UserInfo struct {
	Username      string    `json:"username"`
	Authenticated bool      `json:"authenticated"`
	AuthTime      time.Time `json:"authTime"`
}

// HandleHostList returns the list of available hosts for the authenticated user
func (h *Handler) HandleHostList(w http.ResponseWriter, r *http.Request) {
	id := identity.FromRequestCtx(r)

	if !id.Authenticated() {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	var hosts []Host

	// Simplified host selection - all modes work the same for the user
	if h.hostSelection == "roundrobin" {
		hosts = append(hosts, Host{
			ID:          "roundrobin",
			Name:        "Available Servers",
			Address:     "",
			Description: "Connect to an available server automatically",
			IsDefault:   true,
		})
	} else {
		// For all other modes (signed, unsigned, any), show the actual hosts
		for i, hostAddr := range h.hosts {
			hosts = append(hosts, Host{
				ID:          fmt.Sprintf("host_%d", i),
				Name:        hostAddr,
				Address:     hostAddr,
				Description: fmt.Sprintf("Connect to %s", hostAddr),
				IsDefault:   i == 0,
			})
		}
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(hosts)
}

// HandleUserInfo returns information about the current authenticated user
func (h *Handler) HandleUserInfo(w http.ResponseWriter, r *http.Request) {
	id := identity.FromRequestCtx(r)

	if !id.Authenticated() {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	userInfo := UserInfo{
		Username:      id.UserName(),
		Authenticated: id.Authenticated(),
		AuthTime:      id.AuthTime(),
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(userInfo)
}

// HandleWebInterface serves the main web interface
func (h *Handler) HandleWebInterface(w http.ResponseWriter, r *http.Request) {
	id := identity.FromRequestCtx(r)

	if !id.Authenticated() {
		// Redirect to authentication
		http.Redirect(w, r, "/connect", http.StatusFound)
		return
	}

	// Template data
	templateData := struct {
		Title               string
		Logo                string
		PageTitle           string
		SelectServerMessage string
		PreparingMessage    string
	}{
		Title:               h.webConfig.Branding.Title,
		Logo:                h.webConfig.Branding.Logo,
		PageTitle:           h.webConfig.Branding.PageTitle,
		SelectServerMessage: h.webConfig.Messages.SelectServer,
		PreparingMessage:    h.webConfig.Messages.Preparing,
	}

	w.Header().Set("Content-Type", "text/html")
	if err := h.htmlTemplate.Execute(w, templateData); err != nil {
		log.Printf("Failed to execute template: %v", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
	}
}
