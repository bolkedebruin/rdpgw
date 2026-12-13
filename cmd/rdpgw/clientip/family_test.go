package clientip

import "testing"

func TestFamilyOf(t *testing.T) {
	cases := []struct {
		ip   string
		want Family
	}{
		{"192.0.2.10", IPv4},
		{"2001:db8::10", IPv6},
		{"::ffff:192.0.2.10", IPv4},
		{"", Unknown},
		{"not-an-ip", Unknown},
		{"192.0.2.10:443", Unknown},
	}
	for _, tc := range cases {
		if got := FamilyOf(tc.ip); got != tc.want {
			t.Errorf("FamilyOf(%q) = %d, want %d", tc.ip, got, tc.want)
		}
	}
}

func TestFamiliesDiffer(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"192.0.2.10", "2001:db8::10", true},
		{"2001:db8::10", "192.0.2.10", true},
		{"192.0.2.10", "192.0.2.11", false},
		{"2001:db8::10", "2001:db8::11", false},
		{"::ffff:192.0.2.10", "192.0.2.10", false},
		{"not-an-ip", "192.0.2.10", false},
		{"", "2001:db8::10", false},
	}
	for _, tc := range cases {
		if got := FamiliesDiffer(tc.a, tc.b); got != tc.want {
			t.Errorf("FamiliesDiffer(%q, %q) = %t, want %t", tc.a, tc.b, got, tc.want)
		}
	}
}
