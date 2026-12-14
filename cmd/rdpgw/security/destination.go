package security

import (
	"fmt"
	"net"
	"strconv"
)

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
	allowedPorts := p.allowedPorts
	if len(allowedPorts) == 0 {
		allowedPorts = map[int]struct{}{3389: {}}
	}
	if _, ok := allowedPorts[portNum]; !ok {
		return fmt.Errorf("port %d not in allow-list", portNum)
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

func checkPublicIP(host string, ip net.IP) error {
	switch {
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
