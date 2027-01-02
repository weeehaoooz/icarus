package ldap

// Security WP6 (F12): LDAP binds never fall back to cleartext.

import (
	"crypto/tls"
	"net"
	"testing"

	"icarus-auth-ms/internal/models"
)

func TestTransportFor(t *testing.T) {
	cases := []struct {
		url      string
		insecure bool
		want     transportMode
		wantErr  bool
	}{
		{"ldaps://ldap.example.com:636", false, modeLDAPS, false},
		{"LDAPS://ldap.example.com", true, modeLDAPS, false},
		{"ldap://ldap.example.com:389", false, modeStartTLS, false},
		{"ldap://ldap.example.com:389", true, modeInsecure, false},
		{"ldapi:///var/run/slapd.sock", false, 0, true},
		{"ldap.example.com:389", false, 0, true},
		{"", false, 0, true},
	}
	for _, c := range cases {
		mode, cfg, err := transportFor(c.url, c.insecure)
		if (err != nil) != c.wantErr {
			t.Errorf("%q: err=%v, wantErr=%v", c.url, err, c.wantErr)
			continue
		}
		if c.wantErr {
			continue
		}
		if mode != c.want {
			t.Errorf("%q insecure=%v: mode %d, want %d", c.url, c.insecure, mode, c.want)
		}
		if mode != modeInsecure {
			if cfg == nil || cfg.ServerName != "ldap.example.com" || cfg.MinVersion != tls.VersionTLS12 || cfg.InsecureSkipVerify {
				t.Errorf("%q: bad TLS config %+v", c.url, cfg)
			}
		}
	}
}

// fakeLDAP accepts connections, reads the first request and closes: it never speaks TLS.
func fakeLDAP(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				buf := make([]byte, 512)
				_, _ = c.Read(buf)
				c.Close()
			}(c)
		}
	}()
	return ln.Addr().String()
}

func TestDialAndBind_StartTLSFailureAborts(t *testing.T) {
	t.Setenv(InsecureEnv, "")
	addr := fakeLDAP(t)
	cfg := &models.LDAPConfig{ServerURL: "ldap://" + addr, BindDN: "cn=svc", BindPassword: "secret"}
	if l, err := DialAndBind(cfg); err == nil {
		l.Close()
		t.Fatal("want an error when StartTLS fails, got a connection (bind would be cleartext)")
	}
}

func TestDialAndBind_InsecureDevAllowsCleartext(t *testing.T) {
	t.Setenv(InsecureEnv, "true")
	addr := fakeLDAP(t)
	// No BindDN, so no bind is attempted: the connection itself must be allowed.
	l, err := DialAndBind(&models.LDAPConfig{ServerURL: "ldap://" + addr})
	if err != nil {
		t.Fatalf("insecure dev: want a cleartext connection, got %v", err)
	}
	l.Close()
}
