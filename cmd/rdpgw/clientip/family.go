// Package clientip holds helpers for the client ip addresses the gateway
// binds tokens to.
package clientip

import "net/netip"

// Family is the address family of an ip address.
type Family int

const (
	// Unknown is returned for anything that is not an ip address.
	Unknown Family = iota
	IPv4
	IPv6
)

// FamilyOf returns the address family of ip. An IPv4-mapped IPv6 address
// counts as IPv4.
func FamilyOf(ip string) Family {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return Unknown
	}
	if addr.Unmap().Is4() {
		return IPv4
	}
	return IPv6
}

// FamiliesDiffer reports whether a and b are both ip addresses and of
// different families.
func FamiliesDiffer(a, b string) bool {
	fa, fb := FamilyOf(a), FamilyOf(b)
	return fa != Unknown && fb != Unknown && fa != fb
}
