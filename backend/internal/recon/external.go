package recon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"syscall"
	"time"

	"golang.org/x/net/publicsuffix"

	"vigia/internal/model"
)

// ---- Conexiones a servicios de terceros ----

// nonPublic son rangos que IsGlobalUnicast() considera "globales" pero que no
// lo son. Los de transición IPv6 (NAT64, 6to4, Teredo) incrustan una IPv4
// arbitraria, incluida 127.0.0.1, dentro de una IPv6 de apariencia pública.
var nonPublic = func() []netip.Prefix {
	var out []netip.Prefix
	for _, c := range []string{
		"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15",
		"198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4",
		"::/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/32", "2001:db8::/32", "2002::/16", "fec0::/10",
	} {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}()

// publicOnly rechaza, en el momento de conectar, cualquier dirección que no
// sea pública. Los servidores WHOIS y crt.sh son terceros: lo que nos
// respondan (un "refer:", una redirección) no puede llevarnos a la red
// interna. Al validar en Control se comprueba la IP real ya resuelta, así que
// tampoco sirve el DNS rebinding.
func publicOnly(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return err
	}
	ip = ip.Unmap()
	blocked := !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()
	for _, p := range nonPublic {
		if p.Contains(ip) {
			blocked = true
		}
	}
	if blocked {
		return fmt.Errorf("dirección no pública bloqueada: %s", ip)
	}
	return nil
}

func publicDialer(timeout time.Duration) *net.Dialer {
	return &net.Dialer{Timeout: timeout, Control: publicOnly}
}

// newPublicHTTPClient es el cliente para crt.sh: solo IPs públicas, solo
// HTTPS y sin redirecciones a otros esquemas.
func newPublicHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 40 * time.Second, // crt.sh es lento
		Transport: &http.Transport{
			Proxy:       nil,
			DialContext: publicDialer(8 * time.Second).DialContext,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 || req.URL.Scheme != "https" {
				return errors.New("redirección no permitida")
			}
			return nil
		},
	}
}

// ---- Certificate Transparency (crt.sh) ----

type crtEntry struct {
	NameValue string `json:"name_value"`
}

// parseCRT extrae los nombres que cuelgan de host (excluye el propio host).
func parseCRT(body []byte, host string) ([]string, error) {
	var entries []crtEntry
	if err := json.Unmarshal(body, &entries); err != nil {
		return nil, err
	}
	seen := map[string]struct{}{}
	var out []string
	for _, e := range entries {
		for _, n := range strings.Split(e.NameValue, "\n") {
			n = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(n, "*.")))
			if n == "" || n == host || !strings.HasSuffix(n, "."+host) {
				continue
			}
			if _, ok := seen[n]; ok {
				continue
			}
			seen[n] = struct{}{}
			out = append(out, n)
		}
	}
	return out, nil
}

func (m *Module) certTransparency(ctx context.Context, host string, findings *[]model.Finding) []string {
	base := m.CRTURL
	if base == "" {
		base = "https://crt.sh/"
	}
	u := base + "?q=" + url.QueryEscape("%."+host) + "&output=json"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", "Vigia/1.0 (recon pasivo)")
	resp, err := m.HTTP.Do(req)
	if err != nil {
		*findings = append(*findings, find("Certificate Transparency no disponible", model.SevInfo, err.Error(),
			"crt.sh no respondió; los subdominios por certificados no se pudieron listar.", "Reintenta más tarde."))
		return nil
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode != http.StatusOK {
		*findings = append(*findings, find("Certificate Transparency no disponible", model.SevInfo, "crt.sh respondió "+resp.Status,
			"crt.sh suele saturarse; los subdominios por certificados no se pudieron listar.", "Reintenta más tarde."))
		return nil
	}
	names, err := parseCRT(body, host)
	if err != nil {
		return nil
	}
	return names
}

// ---- WHOIS ----

var (
	referRe    = regexp.MustCompile(`(?im)^\s*(?:refer|whois|registrar whois server):\s*(\S+)`)
	registrarR = regexp.MustCompile(`(?im)^\s*registrar:\s*(.+)$`)
	expiryRe   = regexp.MustCompile(`(?im)^\s*(?:registry expiry date|registrar registration expiration date|expiry date|expires|paid-till):\s*(\S+)`)
)

func whoisQuery(ctx context.Context, server, port, query string) (string, error) {
	c, err := publicDialer(8*time.Second).DialContext(ctx, "tcp", net.JoinHostPort(server, port))
	if err != nil {
		return "", err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := fmt.Fprintf(c, "%s\r\n", query); err != nil {
		return "", err
	}
	b, _ := io.ReadAll(io.LimitReader(c, 64<<10))
	return string(b), nil
}

func parseWhois(text string) (registrar string, expires time.Time) {
	if m := registrarR.FindStringSubmatch(text); m != nil {
		registrar = strings.TrimSpace(m[1])
	}
	if m := expiryRe.FindStringSubmatch(text); m != nil {
		for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05Z", "2006-01-02", "02-Jan-2006"} {
			if t, err := time.Parse(layout, m[1]); err == nil {
				expires = t
				break
			}
		}
	}
	return
}

var whoisHostRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)

type whoisFn func(ctx context.Context, server, query string) (string, error)

// whoisChain sigue las referencias IANA → registro → registrador. Las
// respuestas se fusionan (primer valor no vacío de cada campo) y los servidores
// ya consultados no se repiten: Verisign, por ejemplo, anuncia como
// "Registrar WHOIS Server" a whois.iana.org, lo que cerraría un ciclo y
// pisaría la respuesta útil con la de IANA.
func whoisChain(ctx context.Context, domain string, query whoisFn) (string, time.Time, error) {
	server := "whois.iana.org"
	visited := map[string]bool{}
	var registrar string
	var expires time.Time
	var got bool
	for hop := 0; hop < 4 && !visited[server]; hop++ {
		visited[server] = true
		// IANA se consulta por el TLD: siempre responde con el servidor WHOIS
		// del registro. Por el dominio completo solo contestaría bien en el caso
		// de dominios que IANA misma posee (como example.com).
		q := domain
		if server == "whois.iana.org" {
			q = domain[strings.LastIndex(domain, ".")+1:]
		}
		text, err := query(ctx, server, q)
		if err != nil {
			if got {
				break
			}
			return "", time.Time{}, err
		}
		got = true
		reg, exp := parseWhois(text)
		if registrar == "" {
			registrar = reg
		}
		if expires.IsZero() {
			expires = exp
		}
		next := referRe.FindStringSubmatch(text)
		if next == nil {
			break
		}
		// El destino lo dicta un tercero: debe ser un nombre de host válido.
		server = strings.ToLower(strings.TrimSuffix(next[1], "."))
		if _, err := netip.ParseAddr(server); err == nil || !whoisHostRe.MatchString(server) {
			break // ni IPs literales ni nombres mal formados
		}
	}
	return registrar, expires, nil
}

func defaultWhois(ctx context.Context, domain string) (string, time.Time, error) {
	return whoisChain(ctx, domain, func(ctx context.Context, server, q string) (string, error) {
		return whoisQuery(ctx, server, "43", q)
	})
}

func (m *Module) whois(ctx context.Context, host string) []model.Finding {
	domain, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return nil
	}
	fn := m.WhoisFn
	if fn == nil {
		fn = defaultWhois
	}
	registrar, expires, err := fn(ctx, domain)
	if err != nil {
		return []model.Finding{find("WHOIS no disponible", model.SevInfo, err.Error(),
			"No se pudo consultar el servidor WHOIS.", "Reintenta más tarde o revisa que el puerto 43 de salida esté permitido.")}
	}
	ev := "Dominio: " + domain
	if registrar != "" {
		ev += "\nRegistrador: " + registrar
	}
	if !expires.IsZero() {
		ev += "\nExpira: " + expires.Format("2006-01-02")
	}
	out := []model.Finding{find("WHOIS", model.SevInfo, ev, "Datos públicos de registro del dominio.", "Sin acción necesaria.")}
	if !expires.IsZero() {
		left := time.Until(expires)
		switch {
		case left < 0:
			out = append(out, find("Dominio expirado", model.SevHigh, ev, "Un dominio expirado puede ser registrado por un tercero.", "Renueva el dominio de inmediato."))
		case left < 30*24*time.Hour:
			out = append(out, find("El dominio expira pronto", model.SevMedium, ev, "Si expira, el sitio y el correo dejan de funcionar y el dominio puede ser tomado.", "Renueva el dominio y activa la renovación automática."))
		}
	}
	return out
}
