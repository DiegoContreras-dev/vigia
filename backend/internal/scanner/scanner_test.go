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
