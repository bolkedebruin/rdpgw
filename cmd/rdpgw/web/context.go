package web

import (
	"log"
	"net"
	"net/http"
	"strings"

	"github.com/bolkedebruin/rdpgw/cmd/rdpgw/identity"
	"github.com/jcmturner/goidentity/v6"
)

// trustedProxyNets is the CIDR allow-list of upstream proxies whose
// X-Forwarded-For header is honored. Empty (the default) means XFF is
// ignored entirely and the client IP is taken from r.RemoteAddr.
var trustedProxyNets []*net.IPNet

// InitTrustedProxies parses the operator-supplied CIDRs once at startup.
// A bad CIDR is fatal; an empty list disables XFF-derived client-IP
// attribution.
func InitTrustedProxies(cidrs []string) {
	nets := make([]*net.IPNet, 0, len(cidrs))
	for _, raw := range cidrs {
		_, n, err := net.ParseCIDR(raw)
		if err != nil {
			log.Fatalf("trustedproxies: invalid CIDR %q: %s", raw, err)
		}
		nets = append(nets, n)
	}
	trustedProxyNets = nets
}

func remoteIsTrustedProxy(remoteAddr string) bool {
	if len(trustedProxyNets) == 0 {
		return false
	}
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	for _, n := range trustedProxyNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// clientAddress returns the client ip of a request and the proxies it
// passed. Each proxy adds the address it received the request from to the
// end of X-Forwarded-For, and a client can put any value at the start.
// So the client is the last address that is not a trusted proxy, read
// from the end. The header is only used when the request comes from a
// trusted proxy.
func clientAddress(remoteAddr string, forwardedFor []string) (string, []string) {
	clientIp, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		clientIp = remoteAddr
	}
	if !remoteIsTrustedProxy(remoteAddr) {
		return clientIp, nil
	}

	var hops []string
	for _, h := range forwardedFor {
		for _, a := range strings.Split(h, ",") {
			if a = strings.TrimSpace(a); a != "" {
				hops = append(hops, a)
			}
		}
	}
	if len(hops) == 0 {
		return clientIp, nil
	}

	i := len(hops) - 1
	for i > 0 && remoteIsTrustedProxy(hops[i]) {
		i--
	}
	var proxies []string
	if i+1 < len(hops) {
		proxies = hops[i+1:]
	}
	return hops[i], proxies
}

func EnrichContext(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, err := GetSessionIdentity(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		if id == nil {
			// The handlers that sign the user in save the identity. An
			// anonymous identity is not saved, so a request without a
			// session does not create one.
			id = identity.NewUser()
		}

		log.Printf("Identity SessionId: %s, UserName: %s: Authenticated: %t",
			id.SessionId(), id.UserName(), id.Authenticated())

		id.SetAttribute(identity.AttrRemoteAddr, r.RemoteAddr)

		clientIp, proxies := clientAddress(r.RemoteAddr, r.Header.Values("X-Forwarded-For"))
		id.SetAttribute(identity.AttrClientIp, clientIp)
		id.SetAttribute(identity.AttrProxies, proxies)

		next.ServeHTTP(w, identity.AddToRequestCtx(id, r))
	})
}

func TransposeSPNEGOContext(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gid := goidentity.FromHTTPRequestContext(r)
		if gid != nil {
			id := identity.FromRequestCtx(r)
			id.SetUserName(gid.UserName())
			id.SetAuthenticated(gid.Authenticated())
			id.SetDomain(gid.Domain())
			id.SetAuthTime(gid.AuthTime())
			r = identity.AddToRequestCtx(id, r)
		}
		next.ServeHTTP(w, r)
	})
}
