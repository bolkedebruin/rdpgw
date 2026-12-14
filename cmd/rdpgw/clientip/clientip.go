// Package clientip compares client IP addresses, optionally by network prefix.
//
// Clients behind carrier-grade NAT can leave the NAT pool from different
// public addresses within seconds, so an exact comparison rejects legitimate
// sessions. When a prefix length is configured, two addresses are considered
// the same client if they fall into the same network of that size.
package clientip

import (
	"fmt"
	"log"
	"net/netip"
)

// Smallest prefix lengths Validate accepts. A shorter prefix makes the
// binding of a token to a client address meaningless.
const (
	MinPrefixV4 = 16
	MinPrefixV6 = 32
)

// Prefix lengths below these are accepted but logged as a warning at startup.
const (
	warnPrefixV4 = 24
	warnPrefixV6 = 48
)

// PrefixV4 and PrefixV6 are the prefix lengths used by Match. 0 disables
// prefix matching for that family and requires an exact match.
var (
	PrefixV4 int
	PrefixV6 int
)

// Validate checks that the prefix lengths are 0 (exact match) or within the
// allowed range for their family.
func Validate(v4, v6 int) error {
	if v4 != 0 && (v4 < MinPrefixV4 || v4 > 32) {
		return fmt.Errorf("security.clientipprefixv4 must be 0 or between %d and 32, got %d "+
			"(a shorter prefix would disable the client ip check)", MinPrefixV4, v4)
	}
	if v6 != 0 && (v6 < MinPrefixV6 || v6 > 128) {
		return fmt.Errorf("security.clientipprefixv6 must be 0 or between %d and 128, got %d "+
			"(a shorter prefix would disable the client ip check)", MinPrefixV6, v6)
	}
	return nil
}

// LogConfig logs at startup whether prefix matching is enabled, and warns
// about prefixes wide enough to weaken the client ip check. It logs nothing
// when both prefixes are 0.
func LogConfig(v4, v6 int) {
	if v4 == 0 && v6 == 0 {
		return
	}
	log.Printf("Client ip prefix matching is enabled: security.clientipprefixv4 /%d, "+
		"security.clientipprefixv6 /%d (0 means exact match)", v4, v6)
	if v4 != 0 && v4 < warnPrefixV4 {
		log.Printf("WARNING: security.clientipprefixv4 /%d is wide: a token is valid for every client in "+
			"that network, often unrelated subscribers behind the same carrier-grade NAT. "+
			"Use /%d or narrower", v4, warnPrefixV4)
	}
	if v6 != 0 && v6 < warnPrefixV6 {
		log.Printf("WARNING: security.clientipprefixv6 /%d is wide: a token is valid for every client in "+
			"that network. Use /%d or narrower", v6, warnPrefixV6)
	}
}

// Match reports whether a and b identify the same client. Without a
// configured prefix (or if either value is not an IP address) it is an exact
// string comparison. An empty address never matches, not even another empty
// one. Otherwise both addresses must be of the same family
// (IPv4-mapped IPv6 addresses count as IPv4) and share the configured prefix.
func Match(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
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
