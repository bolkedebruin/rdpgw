package main

import (
	"net/url"
	"reflect"
	"testing"
)

func TestListenAddress(t *testing.T) {
	tests := []struct {
		name        string
		bindAddress string
		port        int
		want        string
	}{
		{name: "all interfaces", port: 443, want: ":443"},
		{name: "IPv4", bindAddress: "127.0.0.1", port: 443, want: "127.0.0.1:443"},
		{name: "IPv6", bindAddress: "::1", port: 443, want: "[::1]:443"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := listenAddress(test.bindAddress, test.port); got != test.want {
				t.Fatalf("listenAddress(%q, %d) = %q, want %q", test.bindAddress, test.port, got, test.want)
			}
		})
	}
}

func TestHostnames(t *testing.T) {
	gw, _ := url.Parse("https://gw.example.com:8443/callback")
	v6, _ := url.Parse("https://gw6.example.com")
	ip, _ := url.Parse("https://[2001:db8::1]:443")
	got := hostnames(gw, nil, v6, ip)
	want := []string{"gw.example.com", "gw6.example.com"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("hostnames = %v, want %v", got, want)
	}
}
