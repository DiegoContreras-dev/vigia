// Package scanner define el contrato que cumplen los módulos de escaneo.
package scanner

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"vigia/internal/allowlist"
	"vigia/internal/model"
)

// Module es una unidad de escaneo. Debe respetar ctx (cancelación y timeout).
type Module interface {
	Name() string
	Scan(ctx context.Context, t Target, env *Env) ([]model.Finding, error)
}

// Env agrupa lo que los módulos necesitan y no deben construir ellos mismos.
type Env struct {
	Allow  *allowlist.List
	Client *http.Client // cliente HTTP con allowlist y anti-SSRF
	Opts   model.Options

	PortConcurrency int
	PortDelay       time.Duration
}

// looksLikeCIDR detecta "dirección/número" para no tratar un CIDR mal escrito
// como un host con una ruta que se ignora.
var looksLikeCIDR = regexp.MustCompile(`^[0-9a-fA-F:.]+/[0-9]+$`)

// MaxRangeBits es el rango más grande aceptado: /24 (256 direcciones).
const MaxRangeBits = 24

// Target es un objetivo ya parseado.
type Target struct {
	Raw    string
	Host   string // para un rango, el CIDR normalizado
	Port   int    // 0 si no se indicó
	Scheme string // "http", "https" o "" si no se indicó

	// Prefix no es nil cuando el objetivo es un rango de red IPv4.
	Prefix *netip.Prefix
}

// IsRange indica si el objetivo es un rango de red y no un host.
func (t Target) IsRange() bool { return t.Prefix != nil }

// AllowedBy indica si la lista cubre el objetivo completo: para un rango, cada
// una de sus direcciones.
func (t Target) AllowedBy(l *allowlist.List) bool {
	if t.Prefix != nil {
		return l.CoversPrefix(*t.Prefix)
	}
	return l.AllowsHost(t.Host)
}

// Hosts expande un rango a las direcciones escaneables. Omite la dirección de
// red y la de broadcast, salvo en /31 y /32 donde no existen.
func (t Target) Hosts() []netip.Addr {
	if t.Prefix == nil {
		return nil
	}
	var out []netip.Addr
	p := *t.Prefix
	for a := p.Addr(); a.IsValid() && p.Contains(a); a = a.Next() {
		out = append(out, a)
	}
	if p.Bits() <= 30 && len(out) > 2 {
		out = out[1 : len(out)-1]
	}
	return out
}

func parseRange(raw string, p netip.Prefix) (Target, error) {
	p = p.Masked()
	if !p.Addr().Is4() {
		return Target{}, errors.New("solo se admiten rangos IPv4")
	}
	if p.Bits() < MaxRangeBits {
		return Target{}, errors.New("rango demasiado grande: el máximo es /24 (256 direcciones)")
	}
	if p.Bits() == 32 {
		return Target{Raw: raw, Host: p.Addr().String()}, nil
	}
	return Target{Raw: raw, Host: p.String(), Prefix: &p}, nil
}

// ParseTarget acepta "host", "host:puerto", "IP", "[::1]" o una URL http(s).
// La ruta se ignora: el escáner trabaja sobre la raíz del sitio.
func ParseTarget(raw string) (Target, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 300 || strings.ContainsAny(raw, " \t\r\n\x00") {
		return Target{}, errors.New("objetivo inválido")
	}
	t := Target{Raw: raw}

	if p, err := netip.ParsePrefix(raw); err == nil {
		return parseRange(raw, p)
	}
	if looksLikeCIDR.MatchString(raw) {
		return Target{}, errors.New("CIDR inválido")
	}
	if a, err := netip.ParseAddr(strings.Trim(raw, "[]")); err == nil {
		t.Host = a.String()
		return t, nil
	}

	s := raw
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil {
			return Target{}, errors.New("URL inválida")
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			return Target{}, errors.New("solo se admiten URLs http o https")
		}
		t.Scheme = u.Scheme
		s = raw
	} else {
		s = "//" + raw
	}
	u, err := url.Parse(s)
	if err != nil || u.Hostname() == "" {
		return Target{}, errors.New("objetivo inválido")
	}
	if u.User != nil {
		return Target{}, errors.New("el objetivo no puede incluir credenciales")
	}
	t.Host = strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return Target{}, errors.New("puerto inválido")
		}
		t.Port = n
	}
	return t, nil
}

// HostPort devuelve host o host:puerto, con corchetes para IPv6.
func (t Target) HostPort() string {
	if t.Port != 0 {
		return net.JoinHostPort(t.Host, strconv.Itoa(t.Port))
	}
	if strings.Contains(t.Host, ":") {
		return "[" + t.Host + "]"
	}
	return t.Host
}

// BaseURL arma scheme://host[:puerto].
func (t Target) BaseURL(scheme string) string { return scheme + "://" + t.HostPort() }

// IsIP indica si el host es una IP literal.
func (t Target) IsIP() bool {
	_, err := netip.ParseAddr(t.Host)
	return err == nil
}
