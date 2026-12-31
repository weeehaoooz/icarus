package securitylog

// Client IP resolution (Security WP6, F11). Shared by all three services via icarus-common.
//
// X-Forwarded-For is only believed when the direct peer (RemoteAddr) is a trusted
// proxy from ICARUS_TRUSTED_PROXIES (comma-separated CIDRs or bare IPs). The client
// is then the right-most hop that is not itself trusted. With the variable unset,
// nobody is trusted and RemoteAddr is used. X-Real-IP is ignored.

import (
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
)

var (
	trustedMu      sync.RWMutex
	trustedProxies []netip.Prefix
	trustedOnce    sync.Once
)

// ParseTrustedProxies parses a comma-separated list of CIDRs or bare IPs.
func ParseTrustedProxies(list string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, item := range strings.Split(list, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if strings.Contains(item, "/") {
			p, err := netip.ParsePrefix(item)
			if err != nil {
				return nil, fmt.Errorf("invalid trusted proxy CIDR %q: %w", item, err)
			}
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(item)
		if err != nil {
			return nil, fmt.Errorf("invalid trusted proxy IP %q: %w", item, err)
		}
		a = a.Unmap()
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out, nil
}

// SetTrustedProxies replaces the trusted proxy list (used by main and tests).
func SetTrustedProxies(list string) error {
	p, err := ParseTrustedProxies(list)
	if err != nil {
		return err
	}
	trustedOnce.Do(func() {}) // an explicit setting wins over the env default
	trustedMu.Lock()
	trustedProxies = p
	trustedMu.Unlock()
	return nil
}

func loadTrustedFromEnv() {
	trustedOnce.Do(func() {
		p, err := ParseTrustedProxies(os.Getenv("ICARUS_TRUSTED_PROXIES"))
		if err != nil {
			// Fail safe: trust nobody rather than a half-parsed list.
			log.Printf("[securitylog] ignoring ICARUS_TRUSTED_PROXIES: %v", err)
			p = nil
		}
		trustedMu.Lock()
		trustedProxies = p
		trustedMu.Unlock()
	})
}

func isTrusted(a netip.Addr) bool {
	trustedMu.RLock()
	defer trustedMu.RUnlock()
	for _, p := range trustedProxies {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func parseIP(s string) (netip.Addr, bool) {
	s = strings.TrimSpace(s)
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	a, err := netip.ParseAddr(strings.Trim(s, "[]"))
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

// GetClientIP returns the client IP for logging and rate limiting.
func GetClientIP(r *http.Request) string {
	if r == nil {
		return ""
	}
	loadTrustedFromEnv()
	peer, ok := parseIP(r.RemoteAddr)
	if !ok {
		return r.RemoteAddr
	}
	if !isTrusted(peer) {
		return peer.String()
	}
	var hops []string
	for _, h := range r.Header.Values("X-Forwarded-For") {
		hops = append(hops, strings.Split(h, ",")...)
	}
	// Walk right to left: the first hop that is not a trusted proxy is the client.
	for i := len(hops) - 1; i >= 0; i-- {
		a, ok := parseIP(hops[i])
		if !ok {
			// Garbage from an untrusted source: stop and use the last good address.
			break
		}
		if !isTrusted(a) {
			return a.String()
		}
		peer = a
	}
	return peer.String()
}
