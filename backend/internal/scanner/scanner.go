// Package scanner define el contrato que cumplen los módulos de escaneo.
package scanner

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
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

// Target es un objetivo ya parseado.
type Target struct {
	Raw    string
	Host   string
	Port   int    // 0 si no se indicó
	Scheme string // "http", "https" o "" si no se indicó
}

// ParseTarget acepta "host", "host:puerto", "IP", "[::1]" o una URL http(s).
// La ruta se ignora: el escáner trabaja sobre la raíz del sitio.
func ParseTarget(raw string) (Target, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 300 || strings.ContainsAny(raw, " \t\r\n\x00") {
		return Target{}, errors.New("objetivo inválido")
	}
	t := Target{Raw: raw}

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
