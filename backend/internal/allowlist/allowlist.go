// Package allowlist decide qué objetivos puede tocar el escáner.
//
// Es la barrera principal de seguridad: lo que no está en la lista no se
// escanea, ni siquiera por una redirección o un subdominio descubierto.
package allowlist

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strings"
)

var ErrNotAllowed = errors.New("el objetivo no está en la allowlist")

// metadata son los endpoints de metadatos de nubes (AWS/GCP/Azure, AWS IPv6 y
// Alibaba). Se bloquean salvo que estén listados explícitamente como IP.
var metadata = map[netip.Addr]struct{}{
	netip.MustParseAddr("169.254.169.254"): {},
	netip.MustParseAddr("fd00:ec2::254"):   {},
	netip.MustParseAddr("100.100.100.200"): {},
}

func isMetadata(a netip.Addr) bool { _, ok := metadata[a]; return ok }

var hostRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9_-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9_-]{0,61}[a-z0-9])?)*$`)

type List struct {
	names     map[string]struct{}
	wildcards []string // ".example.com" para "*.example.com"
	ips       map[netip.Addr]struct{}
	prefixes  []netip.Prefix
	entries   []string

	// Lookup resuelve nombres; se reemplaza en tests.
	Lookup func(ctx context.Context, host string) ([]netip.Addr, error)
}

// Parse lee una lista separada por comas: hostnames, "*.dominio", IPs o CIDR.
func Parse(csv string) (*List, error) {
	l := &List{
		names: map[string]struct{}{},
		ips:   map[netip.Addr]struct{}{},
		Lookup: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		},
	}
	for _, raw := range strings.Split(csv, ",") {
		e := strings.ToLower(strings.TrimSpace(raw))
		if e == "" {
			continue
		}
		switch {
		case strings.HasPrefix(e, "*."):
			suffix := e[1:]
			if !hostRe.MatchString(strings.TrimPrefix(suffix, ".")) {
				return nil, fmt.Errorf("entrada inválida %q", raw)
			}
			l.wildcards = append(l.wildcards, suffix)
		case strings.Contains(e, "/"):
			p, err := netip.ParsePrefix(e)
			if err != nil {
				return nil, fmt.Errorf("CIDR inválido %q: %w", raw, err)
			}
			l.prefixes = append(l.prefixes, p.Masked())
		default:
			if a, err := netip.ParseAddr(e); err == nil {
				l.ips[a.Unmap()] = struct{}{}
			} else if hostRe.MatchString(e) {
				l.names[e] = struct{}{}
			} else {
				return nil, fmt.Errorf("entrada inválida %q", raw)
			}
		}
		l.entries = append(l.entries, e)
	}
	return l, nil
}

// Entries devuelve las entradas normalizadas, para mostrarlas en la UI.
func (l *List) Entries() []string { return append([]string(nil), l.entries...) }

func normalize(h string) string {
	h = strings.TrimSpace(strings.ToLower(h))
	h = strings.TrimPrefix(strings.TrimSuffix(h, "]"), "[")
	return strings.TrimSuffix(h, ".")
}

func (l *List) allowsAddr(a netip.Addr) bool {
	a = a.Unmap()
	if _, ok := l.ips[a]; ok {
		return true
	}
	if isMetadata(a) {
		return false
	}
	for _, p := range l.prefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// AllowsHost indica si un hostname o IP literal está autorizado.
func (l *List) AllowsHost(host string) bool {
	h := normalize(host)
	if h == "" {
		return false
	}
	if a, err := netip.ParseAddr(h); err == nil {
		return l.allowsAddr(a)
	}
	if _, ok := l.names[h]; ok {
		return true
	}
	for _, w := range l.wildcards {
		if strings.HasSuffix(h, w) && len(h) > len(w) {
			return true
		}
	}
	return false
}

// Resolve devuelve las IPs a las que se puede conectar para un host
// autorizado. Quien conecta debe usar estas IPs directamente (sin volver a
// resolver) para evitar DNS rebinding.
func (l *List) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	h := normalize(host)
	if !l.AllowsHost(h) {
		return nil, fmt.Errorf("%w: %s", ErrNotAllowed, host)
	}
	if a, err := netip.ParseAddr(h); err == nil {
		return []netip.Addr{a.Unmap()}, nil
	}
	addrs, err := l.Lookup(ctx, h)
	if err != nil {
		return nil, fmt.Errorf("no se pudo resolver %s: %w", h, err)
	}
	// Un comodín cubre subdominios que puede crear cualquiera con acceso al DNS
	// del dominio, así que no debe llevarnos a la red interna.
	wildcardOnly := l.wildcardOnly(h)
	var out []netip.Addr
	for _, a := range addrs {
		a = a.Unmap()
		if isMetadata(a) {
			if _, ok := l.ips[a]; !ok {
				continue
			}
		}
		if wildcardOnly && isInternal(a) && !l.allowsAddr(a) {
			continue
		}
		out = append(out, a)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s no resuelve a una dirección permitida", h)
	}
	return out, nil
}

// wildcardOnly indica si el host está autorizado solo por un comodín, no por
// aparecer con su nombre exacto en la lista.
func (l *List) wildcardOnly(h string) bool {
	if _, ok := l.names[h]; ok {
		return false
	}
	for _, w := range l.wildcards {
		if strings.HasSuffix(h, w) && len(h) > len(w) {
			return true
		}
	}
	return false
}

// isInternal es true para direcciones que no son de Internet público:
// loopback, privadas, link-local, no especificadas y multicast.
func isInternal(a netip.Addr) bool {
	return a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() ||
		a.IsLinkLocalMulticast() || a.IsMulticast() || a.IsUnspecified()
}

// CoversPrefix indica si TODAS las direcciones del rango están autorizadas.
// Un rango solo se escanea si la lista lo cubre entero: nunca por partes.
func (l *List) CoversPrefix(p netip.Prefix) bool {
	p = p.Masked()
	for _, q := range l.prefixes {
		if q.Bits() <= p.Bits() && q.Contains(p.Addr()) && !l.hitsMetadata(p) {
			return true
		}
	}
	// Sin un CIDR que lo cubra, cada dirección debe estar listada una a una.
	if p.Bits() < 24 {
		return false
	}
	for a := p.Addr(); a.IsValid() && p.Contains(a); a = a.Next() {
		if !l.allowsAddr(a) {
			return false
		}
	}
	return true
}

// hitsMetadata es true si el rango contiene un endpoint de metadatos que no
// está listado explícitamente como IP.
func (l *List) hitsMetadata(p netip.Prefix) bool {
	for m := range metadata {
		if p.Contains(m) {
			if _, ok := l.ips[m]; !ok {
				return true
			}
		}
	}
	return false
}
