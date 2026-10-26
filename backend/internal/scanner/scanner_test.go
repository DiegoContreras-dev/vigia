package scanner

import "testing"

func TestParseTarget(t *testing.T) {
	ok := []struct {
		in     string
		host   string
		port   int
		scheme string
	}{
		{"example.com", "example.com", 0, ""},
		{"Example.COM.", "example.com", 0, ""},
		{"example.com:8080", "example.com", 8080, ""},
		{"https://example.com/ruta?x=1", "example.com", 0, "https"},
		{"http://127.0.0.1:3000", "127.0.0.1", 3000, "http"},
		{"10.0.0.5", "10.0.0.5", 0, ""},
		{"[::1]", "::1", 0, ""},
		{"::1", "::1", 0, ""},
		{"[::1]:8443", "::1", 8443, ""},
	}
	for _, c := range ok {
		got, err := ParseTarget(c.in)
		if err != nil {
			t.Errorf("ParseTarget(%q): %v", c.in, err)
			continue
		}
		if got.Host != c.host || got.Port != c.port || got.Scheme != c.scheme {
			t.Errorf("ParseTarget(%q) = %+v", c.in, got)
		}
	}

	for _, bad := range []string{"", "  ", "a b", "ftp://x.com", "http://user:pw@x.com", "x.com:99999", "x.com:abc", "http://", "x.com\nevil.com"} {
		if _, err := ParseTarget(bad); err == nil {
			t.Errorf("ParseTarget(%q) debió fallar", bad)
		}
	}
}

func TestHostPort(t *testing.T) {
	a, _ := ParseTarget("[::1]:8443")
	if got := a.HostPort(); got != "[::1]:8443" {
		t.Errorf("HostPort = %q", got)
	}
	b, _ := ParseTarget("::1")
	if got := b.BaseURL("https"); got != "https://[::1]" {
		t.Errorf("BaseURL = %q", got)
	}
}

func TestParseTargetRangos(t *testing.T) {
	ok, err := ParseTarget("192.168.1.77/24")
	if err != nil || !ok.IsRange() || ok.Host != "192.168.1.0/24" {
		t.Fatalf("rango válido: %+v %v", ok, err)
	}
	if hs := ok.Hosts(); len(hs) != 254 || hs[0].String() != "192.168.1.1" || hs[253].String() != "192.168.1.254" {
		t.Errorf("un /24 son 254 hosts sin red ni broadcast, obtuvo %d", len(hs))
	}
	if p, _ := ParseTarget("10.0.0.0/30"); len(p.Hosts()) != 2 {
		t.Errorf("un /30 son 2 hosts")
	}
	if p, _ := ParseTarget("10.0.0.0/31"); len(p.Hosts()) != 2 {
		t.Errorf("un /31 son 2 hosts")
	}
	if s, err := ParseTarget("10.0.0.5/32"); err != nil || s.IsRange() || s.Host != "10.0.0.5" {
		t.Errorf("un /32 es un host: %+v %v", s, err)
	}
	for _, bad := range []string{"10.0.0.0/23", "10.0.0.0/8", "0.0.0.0/0", "fd00::/64", "10.0.0.0/33"} {
		if _, err := ParseTarget(bad); err == nil {
			t.Errorf("%q debía rechazarse", bad)
		}
	}
	if h, _ := ParseTarget("http://x.test/"); h.IsRange() {
		t.Error("una URL con barra no es un rango")
	}
}
