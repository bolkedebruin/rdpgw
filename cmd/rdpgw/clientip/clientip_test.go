package clientip

import (
	"bytes"
	"log"
	"os"
	"strings"
	"testing"
)

func setPrefix(t *testing.T, v4, v6 int) {
	t.Helper()
	oldV4, oldV6 := PrefixV4, PrefixV6
	PrefixV4, PrefixV6 = v4, v6
	t.Cleanup(func() { PrefixV4, PrefixV6 = oldV4, oldV6 })
}

func TestMatch(t *testing.T) {
	cases := []struct {
		name   string
		v4, v6 int
		a, b   string
		want   bool
	}{
		{"exact same, no prefix", 0, 0, "203.0.113.10", "203.0.113.10", true},
		{"same /24 but prefix 0", 0, 0, "203.0.113.10", "203.0.113.20", false},
		{"same /24", 24, 0, "203.0.113.10", "203.0.113.20", true},
		{"different /24", 24, 0, "203.0.113.10", "203.0.114.10", false},
		{"same /32 is exact", 32, 0, "203.0.113.10", "203.0.113.11", false},
		{"v4 prefix does not affect v6", 24, 0, "2001:db8::1", "2001:db8::2", false},
		{"v6 same /56", 0, 56, "2001:db8:0:1::1", "2001:db8:0:1::2", true},
		{"v6 same /56 other subnet", 0, 56, "2001:db8:0:1::1", "2001:db8:0:ff::2", true},
		{"v6 different /56", 0, 56, "2001:db8:0:100::1", "2001:db8:0:200::1", false},
		{"v6 prefix does not affect v4", 0, 56, "203.0.113.10", "203.0.113.20", false},
		{"mapped v4 vs v4", 24, 0, "::ffff:203.0.113.10", "203.0.113.20", true},
		{"mapped v4 different /24", 24, 0, "::ffff:203.0.113.10", "203.0.114.20", false},
		{"mixed families", 24, 56, "203.0.113.10", "2001:db8::1", false},
		{"invalid first", 24, 56, "not-an-ip", "203.0.113.10", false},
		{"invalid second", 24, 56, "203.0.113.10", "", false},
		{"both invalid but equal", 24, 56, "garbage", "garbage", true},
		{"both invalid and different", 24, 56, "garbage", "other", false},
		{"empty equal", 0, 0, "", "", false},
		{"empty equal with prefix", 24, 56, "", "", false},
		{"empty and address", 24, 56, "", "203.0.113.10", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setPrefix(t, tc.v4, tc.v6)
			if got := Match(tc.a, tc.b); got != tc.want {
				t.Errorf("Match(%q, %q) with /%d,/%d = %v, want %v", tc.a, tc.b, tc.v4, tc.v6, got, tc.want)
			}
			if got := Match(tc.b, tc.a); got != tc.want {
				t.Errorf("Match(%q, %q) not symmetric", tc.b, tc.a)
			}
		})
	}
}

func TestValidate(t *testing.T) {
	cases := []struct {
		name    string
		v4, v6  int
		wantErr bool
	}{
		{"defaults", 0, 0, false},
		{"max values", 32, 128, false},
		{"typical", 24, 56, false},
		{"v4 minimum", 16, 0, false},
		{"v6 minimum", 0, 32, false},
		{"v4 negative", -1, 0, true},
		{"v4 too large", 33, 0, true},
		{"v4 below minimum", 15, 0, true},
		{"v4 /1", 1, 0, true},
		{"v6 negative", 0, -1, true},
		{"v6 too large", 0, 129, true},
		{"v6 below minimum", 0, 31, true},
		{"v6 /8", 0, 8, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := Validate(tc.v4, tc.v6); (err != nil) != tc.wantErr {
				t.Errorf("Validate(%d, %d) error = %v, wantErr %v", tc.v4, tc.v6, err, tc.wantErr)
			}
		})
	}
}

func TestDescribe(t *testing.T) {
	setPrefix(t, 24, 0)
	if got := Describe("203.0.113.10"); got != " (prefix match /24)" {
		t.Errorf("Describe v4 = %q", got)
	}
	if got := Describe("2001:db8::1"); got != "" {
		t.Errorf("Describe v6 without prefix = %q, want empty", got)
	}
	if got := Describe("garbage"); got != "" {
		t.Errorf("Describe invalid = %q, want empty", got)
	}
}

func TestLogConfig(t *testing.T) {
	cases := []struct {
		name    string
		v4, v6  int
		want    []string
		notWant []string
	}{
		{"disabled logs nothing", 0, 0, nil, []string{"prefix matching", "WARNING"}},
		{"enabled", 24, 64, []string{"prefix matching is enabled", "/24", "/64"}, []string{"WARNING"}},
		{"wide v4", 16, 64, []string{"WARNING: security.clientipprefixv4 /16"}, []string{"clientipprefixv6 /64 is wide"}},
		{"wide v6", 24, 32, []string{"WARNING: security.clientipprefixv6 /32"}, []string{"clientipprefixv4 /24 is wide"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			log.SetOutput(&buf)
			defer log.SetOutput(os.Stderr)
			LogConfig(tc.v4, tc.v6)
			for _, w := range tc.want {
				if !strings.Contains(buf.String(), w) {
					t.Errorf("log %q does not contain %q", buf.String(), w)
				}
			}
			for _, n := range tc.notWant {
				if strings.Contains(buf.String(), n) {
					t.Errorf("log %q contains %q", buf.String(), n)
				}
			}
		})
	}
}
