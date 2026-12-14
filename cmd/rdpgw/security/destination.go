package security

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"syscall"
	"time"
)

// DialTimeout limits how long the gateway waits for a destination.
const DialTimeout = 15 * time.Second

var (
	// sharedAddressSpace is the carrier-grade NAT range of RFC 6598.
	sharedAddressSpace = mustCIDR("100.64.0.0/10")
	// nat64Prefix is the well-known NAT64 prefix of RFC 6052; its last
	// four bytes are an IPv4 address.
	nat64Prefix = mustCIDR("64:ff9b::/96")
)

func mustCIDR(s string) *net.IPNet {
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		panic(err)
	}
	return n
}

// DestinationPolicy limits the destinations of `hostselection: any`. In that
// mode the host comes from the client, so the gateway must not relay to
// internal addresses or to ports other than RDP unless the operator allows it.
type DestinationPolicy struct {
	allowedPorts map[int]struct{}
	allowPrivate bool
}

// Destinations is the policy that CheckHost applies in `any` mode. Its zero
// value allows port 3389 to public addresses only.
var Destinations DestinationPolicy

// NewDestinationPolicy returns a policy for the given ports, 3389 when none
// are given. With allowPrivate, private and loopback addresses are allowed.
func NewDestinationPolicy(allowedPorts []int, allowPrivate bool) DestinationPolicy {
	if len(allowedPorts) == 0 {
		allowedPorts = []int{3389}
	}
	set := make(map[int]struct{}, len(allowedPorts))
	for _, p := range allowedPorts {
		set[p] = struct{}{}
	}
	return DestinationPolicy{allowedPorts: set, allowPrivate: allowPrivate}
}

// Allow returns an error if hostport, a host:port or a bare host meaning
// port 3389, is not an allowed destination.
func (p DestinationPolicy) Allow(hostport string) error {
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		host = hostport
		port = "3389"
	}
	portNum, err := strconv.Atoi(port)
	if err != nil {
		return fmt.Errorf("invalid port %q in %q", port, hostport)
	}
	if err := p.allowPort(portNum); err != nil {
		return err
	}

	if p.allowPrivate {
		return nil
	}

	if ip := net.ParseIP(host); ip != nil {
		return checkPublicIP(host, ip)
	}
	addrs, err := net.LookupIP(host)
	if err != nil {
		return fmt.Errorf("cannot resolve %q: %s", host, err)
	}
	for _, ip := range addrs {
		if err := checkPublicIP(host, ip); err != nil {
			return err
		}
	}
	return nil
}

func (p DestinationPolicy) allowPort(port int) error {
	allowedPorts := p.allowedPorts
	if len(allowedPorts) == 0 {
		allowedPorts = map[int]struct{}{3389: {}}
	}
	if _, ok := allowedPorts[port]; !ok {
		return fmt.Errorf("port %d not in allow-list", port)
	}
	return nil
}

// Dial connects to address, a host:port that Allow accepted. It checks
// each address it connects to, after name resolution, so a name that
// resolves to another address than at the time of Allow is still refused.
func (p DestinationPolicy) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	d := net.Dialer{
		Timeout: DialTimeout,
		Control: func(network, address string, _ syscall.RawConn) error {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			portNum, err := strconv.Atoi(port)
			if err != nil {
				return fmt.Errorf("invalid port %q in %q", port, address)
			}
			if err := p.allowPort(portNum); err != nil {
				return err
			}
			if p.allowPrivate {
				return nil
			}
			ip := net.ParseIP(host)
			if ip == nil {
				return fmt.Errorf("cannot parse address %q", host)
			}
			return checkPublicIP(host, ip)
		},
	}
	return d.DialContext(ctx, network, address)
}

func checkPublicIP(host string, ip net.IP) error {
	if nat64Prefix.Contains(ip) {
		if err := checkPublicIP(host, net.IP(ip.To16()[12:16])); err != nil {
			return err
		}
	}
	switch {
	case sharedAddressSpace.Contains(ip):
		return fmt.Errorf("destination %q (%s) is in the shared address space", host, ip)
	case ip.IsLoopback():
		return fmt.Errorf("destination %q (%s) is loopback", host, ip)
	case ip.IsPrivate():
		return fmt.Errorf("destination %q (%s) is in a private range", host, ip)
	case ip.IsLinkLocalUnicast():
		return fmt.Errorf("destination %q (%s) is link-local", host, ip)
	case ip.IsUnspecified():
		return fmt.Errorf("destination %q (%s) is unspecified", host, ip)
	case ip.IsMulticast():
		return fmt.Errorf("destination %q (%s) is multicast", host, ip)
	}
	return nil
}
