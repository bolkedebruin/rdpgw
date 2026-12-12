// Package clientip compares client IP addresses, optionally by network prefix.
//
// Clients behind carrier-grade NAT can leave the NAT pool from different
// public addresses within seconds, so an exact comparison rejects legitimate
// sessions. When a prefix length is configured, two addresses are considered
// the same client if they fall into the same network of that size.
package clientip

import (
	"fmt"
	"net/netip"
)

// PrefixV4 and PrefixV6 are the prefix lengths used by Match. 0 disables
// prefix matching for that family and requires an exact match.
var (
	PrefixV4 int
	PrefixV6 int
)

// Validate checks that the prefix lengths are within range for their family.
func Validate(v4, v6 int) error {
	if v4 < 0 || v4 > 32 {
		return fmt.Errorf("security.clientipprefixv4 must be between 0 and 32, got %d", v4)
	}
	if v6 < 0 || v6 > 128 {
		return fmt.Errorf("security.clientipprefixv6 must be between 0 and 128, got %d", v6)
	}
	return nil
}

// Match reports whether a and b identify the same client. Without a
// configured prefix (or if either value is not an IP address) it is an exact
// string comparison. Otherwise both addresses must be of the same family
// (IPv4-mapped IPv6 addresses count as IPv4) and share the configured prefix.
func Match(a, b string) bool {
	if a == b {
		return true
	}
	if PrefixV4 == 0 && PrefixV6 == 0 {
		return false
	}
	ipA, errA := netip.ParseAddr(a)
	ipB, errB := netip.ParseAddr(b)
	if errA != nil || errB != nil {
		return false
	}
	ipA, ipB = ipA.Unmap(), ipB.Unmap()
	if ipA.Is4() != ipB.Is4() {
		return false
	}
	bits := PrefixV6
	if ipA.Is4() {
		bits = PrefixV4
	}
	if bits == 0 {
		return ipA == ipB
	}
	pA, errA := ipA.Prefix(bits)
	pB, errB := ipB.Prefix(bits)
	return errA == nil && errB == nil && pA == pB
}

// Describe returns a short description of the prefix configured for the
// family of ip, for use in log messages. It is empty if matching is exact.
func Describe(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	addr = addr.Unmap()
	if addr.Is4() && PrefixV4 > 0 {
		return fmt.Sprintf(" (prefix match /%d)", PrefixV4)
	}
	if addr.Is6() && PrefixV6 > 0 {
		return fmt.Sprintf(" (prefix match /%d)", PrefixV6)
	}
	return ""
}
