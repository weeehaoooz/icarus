package securitylog

// Security WP6 (F11): X-Forwarded-For is only believed from trusted proxies.

import (
	"net/http/httptest"
	"testing"
)

func TestWP6_GetClientIP(t *testing.T) {
	t.Cleanup(func() { _ = SetTrustedProxies("") })
	cases := []struct {
		name, trusted, remote, xff, realIP, want string
	}{
		{"no proxies trusted: spoofed XFF ignored", "", "203.0.113.9:4321", "1.2.3.4", "", "203.0.113.9"},
		{"no proxies trusted: X-Real-IP ignored", "", "203.0.113.9:4321", "", "1.2.3.4", "203.0.113.9"},
		{"untrusted peer: XFF ignored", "10.0.0.0/8", "203.0.113.9:4321", "1.2.3.4", "", "203.0.113.9"},
		{"trusted peer: client from XFF", "10.0.0.0/8", "10.1.2.3:80", "198.51.100.7", "", "198.51.100.7"},
		{"trusted peer: right-most untrusted hop wins over spoofed left", "10.0.0.0/8", "10.1.2.3:80", "1.2.3.4, 198.51.100.7", "", "198.51.100.7"},
		{"trusted chain skipped", "10.0.0.0/8,192.0.2.1", "10.1.2.3:80", "1.2.3.4, 198.51.100.7, 192.0.2.1, 10.9.9.9", "", "198.51.100.7"},
		{"trusted peer, no XFF", "10.0.0.0/8", "10.1.2.3:80", "", "", "10.1.2.3"},
		{"trusted peer: X-Real-IP ignored", "10.0.0.0/8", "10.1.2.3:80", "", "1.2.3.4", "10.1.2.3"},
		{"garbage hop stops the walk", "10.0.0.0/8", "10.1.2.3:80", "1.2.3.4, not-an-ip", "", "10.1.2.3"},
		{"ipv6 peer", "", "[2001:db8::1]:443", "1.2.3.4", "", "2001:db8::1"},
	}
	for _, tc := range cases {
		if err := SetTrustedProxies(tc.trusted); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = tc.remote
		if tc.xff != "" {
			r.Header.Set("X-Forwarded-For", tc.xff)
		}
		if tc.realIP != "" {
			r.Header.Set("X-Real-IP", tc.realIP)
		}
		if got := GetClientIP(r); got != tc.want {
			t.Errorf("%s: want %s, got %s", tc.name, tc.want, got)
		}
	}
}

func TestWP6_ParseTrustedProxies(t *testing.T) {
	if _, err := ParseTrustedProxies("10.0.0.0/8, 192.0.2.1 ,"); err != nil {
		t.Errorf("valid list rejected: %v", err)
	}
	for _, bad := range []string{"10.0.0.0/99", "not-an-ip", "*"} {
		if _, err := ParseTrustedProxies(bad); err == nil {
			t.Errorf("%q: want error", bad)
		}
	}
	if err := SetTrustedProxies("nope"); err == nil {
		t.Errorf("SetTrustedProxies with invalid input: want error")
	}
}
