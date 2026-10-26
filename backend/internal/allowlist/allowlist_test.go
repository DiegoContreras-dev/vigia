package allowlist

import (
	"context"
	"errors"
	"net/netip"
	"testing"
)

func mustParse(t *testing.T, csv string) *List {
	t.Helper()
	l, err := Parse(csv)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestAllowsHost(t *testing.T) {
	l := mustParse(t, "localhost, Example.com, *.lab.test, 10.0.0.5, 192.168.1.0/24, ::1")
	cases := map[string]bool{
		"localhost":         true,
		"LOCALHOST.":        true,
		"example.com":       true,
		"www.example.com":   false, // solo el nombre exacto
		"a.lab.test":        true,
		"x.y.lab.test":      true,
		"lab.test":          false, // el comodín no incluye el dominio base
		"evil-lab.test":     false,
		"10.0.0.5":          true,
		"10.0.0.6":          false,
		"192.168.1.77":      true,
		"192.168.2.1":       false,
		"::1":               true,
		"[::1]":             true,
		"":                  false,
		"google.com":        false,
		"::ffff:10.0.0.5":   true, // IPv4 mapeada a IPv6
		"169.254.169.254":   false,
		"example.com.evil":  false,
		"notexample.com":    false,
		"192.168.1.0.evil":  false,
		"10.0.0.5.nip.io":   false,
		"localhost.evil.io": false,
	}
	for host, want := range cases {
		if got := l.AllowsHost(host); got != want {
			t.Errorf("AllowsHost(%q) = %v, quería %v", host, got, want)
		}
	}
}

func TestMetadataBlockedUnlessExplicit(t *testing.T) {
	l := mustParse(t, "169.254.0.0/16")
	if l.AllowsHost("169.254.169.254") {
		t.Error("la IP de metadatos no debe entrar por un CIDR")
	}
	if !l.AllowsHost("169.254.1.1") {
		t.Error("el resto del CIDR sí debe permitirse")
	}
	l = mustParse(t, "169.254.169.254")
	if !l.AllowsHost("169.254.169.254") {
		t.Error("listada de forma explícita debe permitirse")
	}
}

func TestOtherMetadataEndpointsBlocked(t *testing.T) {
	l := mustParse(t, "fd00::/8, 100.64.0.0/10")
	for _, ip := range []string{"fd00:ec2::254", "100.100.100.200"} {
		if l.AllowsHost(ip) {
			t.Errorf("%s no debe entrar por un CIDR", ip)
		}
	}
	if !l.AllowsHost("100.64.0.1") {
		t.Error("el resto del CIDR sí debe permitirse")
	}
}

func TestParseRejectsGarbage(t *testing.T) {
	for _, bad := range []string{"exa mple.com", "http://x.com", "1.2.3.4/99", "-bad.com", "*.", "a..b"} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("Parse(%q) debió fallar", bad)
		}
	}
}

func TestResolve(t *testing.T) {
	l := mustParse(t, "ok.test, rebind.test")
	l.Lookup = func(_ context.Context, host string) ([]netip.Addr, error) {
		switch host {
		case "ok.test":
			return []netip.Addr{netip.MustParseAddr("203.0.113.9")}, nil
		case "rebind.test":
			return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
		}
		return nil, errors.New("nxdomain")
	}
	ips, err := l.Resolve(context.Background(), "ok.test")
	if err != nil || len(ips) != 1 || ips[0].String() != "203.0.113.9" {
		t.Fatalf("resolución inesperada: %v %v", ips, err)
	}
	if _, err := l.Resolve(context.Background(), "rebind.test"); err == nil {
		t.Error("un nombre permitido que apunta a metadatos debe rechazarse")
	}
	if _, err := l.Resolve(context.Background(), "otro.test"); !errors.Is(err, ErrNotAllowed) {
		t.Errorf("esperaba ErrNotAllowed, obtuve %v", err)
	}
	ips, err = l.Resolve(context.Background(), "ok.test")
	if err != nil {
		t.Fatal(err)
	}
	_ = ips
}

func TestResolveComodinNoLlegaARedInterna(t *testing.T) {
	l := mustParse(t, "*.corp.test, fijo.test, 10.1.0.0/16")
	l.Lookup = func(_ context.Context, host string) ([]netip.Addr, error) {
		switch host {
		case "a.corp.test":
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		case "b.corp.test":
			return []netip.Addr{netip.MustParseAddr("10.1.2.3")}, nil
		case "c.corp.test":
			return []netip.Addr{netip.MustParseAddr("203.0.113.7")}, nil
		case "fijo.test":
			return []netip.Addr{netip.MustParseAddr("192.168.0.9")}, nil
		}
		return nil, errors.New("nxdomain")
	}
	ctx := context.Background()
	if _, err := l.Resolve(ctx, "a.corp.test"); err == nil {
		t.Error("un subdominio comodín que apunta a loopback debe rechazarse")
	}
	if ips, err := l.Resolve(ctx, "b.corp.test"); err != nil || len(ips) != 1 {
		t.Errorf("una IP interna cubierta por un CIDR listado sí se permite: %v %v", ips, err)
	}
	if _, err := l.Resolve(ctx, "c.corp.test"); err != nil {
		t.Errorf("una IP pública vía comodín debe permitirse: %v", err)
	}
	if _, err := l.Resolve(ctx, "fijo.test"); err != nil {
		t.Errorf("un nombre exacto listado es de confianza aunque sea privado: %v", err)
	}
}

func TestCoversPrefix(t *testing.T) {
	cases := []struct {
		list, prefix string
		want         bool
	}{
		{"10.0.0.0/24", "10.0.0.0/24", true},
		{"10.0.0.0/16", "10.0.5.0/24", true},
		{"10.0.0.0/25", "10.0.0.0/24", false}, // cubre solo la mitad
		{"10.0.1.0/24", "10.0.0.0/24", false},
		{"example.com", "10.0.0.0/24", false},
		{"169.254.169.0/24", "169.254.169.0/24", false}, // incluye el endpoint de metadatos
		{"169.254.0.0/16", "169.254.169.0/24", false},
		{"10.0.0.0/30", "10.0.0.0/30", true},
	}
	for _, c := range cases {
		l := mustParse(t, c.list)
		p := netip.MustParsePrefix(c.prefix)
		if got := l.CoversPrefix(p); got != c.want {
			t.Errorf("lista %q, rango %s: %v, quería %v", c.list, c.prefix, got, c.want)
		}
	}
	// Sin CIDR, todas las IPs del rango deben estar listadas una a una.
	l := mustParse(t, "10.0.0.0, 10.0.0.1, 10.0.0.2, 10.0.0.3")
	if !l.CoversPrefix(netip.MustParsePrefix("10.0.0.0/30")) {
		t.Error("IPs listadas una a una deberían cubrir el /30")
	}
}
