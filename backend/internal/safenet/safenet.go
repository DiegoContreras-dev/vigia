// Package safenet construye conexiones salientes que respetan la allowlist.
//
// Resuelve cada host una sola vez y conecta directo a esa IP, así que un
// atacante no puede cambiar el DNS entre la validación y la conexión
// (DNS rebinding). Las redirecciones fuera de la allowlist no se siguen.
package safenet

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"time"

	"vigia/internal/allowlist"
)

const dialTimeout = 8 * time.Second

// Dial abre una conexión TCP a un host autorizado.
func Dial(ctx context.Context, l *allowlist.List, host string, port int, timeout time.Duration) (net.Conn, error) {
	ips, err := l.Resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	d := net.Dialer{Timeout: timeout}
	var last error
	for _, ip := range ips {
		c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(port)))
		if err == nil {
			return c, nil
		}
		last = err
	}
	return nil, last
}

// NewClient crea un cliente HTTP restringido a la allowlist. No valida
// certificados a propósito: el módulo web los inspecciona y reporta aparte.
func NewClient(l *allowlist.List, timeout time.Duration) *http.Client {
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			host, portStr, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			port, err := strconv.Atoi(portStr)
			if err != nil {
				return nil, err
			}
			return Dial(ctx, l, host, port, dialTimeout)
		},
		TLSClientConfig:        &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // ver comentario
		TLSHandshakeTimeout:    dialTimeout,
		ResponseHeaderTimeout:  10 * time.Second,
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 64 << 10,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("demasiadas redirecciones")
			}
			if !l.AllowsHost(req.URL.Hostname()) {
				// Devolvemos la respuesta 3xx tal cual; el módulo la reporta.
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
}

// NoRedirect devuelve una copia del cliente que no sigue redirecciones.
func NoRedirect(c *http.Client) *http.Client {
	cp := *c
	cp.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &cp
}

// Describe resume una respuesta para usarla como evidencia.
func Describe(resp *http.Response) string {
	return fmt.Sprintf("%s %s → %s", resp.Request.Method, resp.Request.URL, resp.Status)
}
