// Package recon es el módulo de reconocimiento: DNS, WHOIS, Certificate
// Transparency, subdominios comunes, correo (SPF/DMARC) y AXFR.
//
// Casi todo es pasivo. Lo único que toca al objetivo son consultas DNS y,
// solo si el nameserver está en la allowlist, un intento de AXFR.
package recon

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"

	"vigia/internal/model"
	"vigia/internal/scanner"
)

// Resolver es el subconjunto de *net.Resolver que usamos (permite tests).
type Resolver interface {
	LookupHost(ctx context.Context, host string) ([]string, error)
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
	LookupNS(ctx context.Context, name string) ([]*net.NS, error)
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupCNAME(ctx context.Context, host string) (string, error)
}

type Module struct {
	R    Resolver
	HTTP *http.Client // para crt.sh (servicio público, no el objetivo)

	CRTURL    string // vacío = crt.sh
	WhoisFn   func(ctx context.Context, domain string) (registrar string, expires time.Time, err error)
	AXFRProbe func(ctx context.Context, nsHost string, domain string) (open bool, records int, err error)
}

// New crea el módulo con las dependencias reales.
func New() *Module {
	return &Module{
		R:    net.DefaultResolver,
		HTTP: &http.Client{Timeout: 20 * time.Second},
	}
}

func (*Module) Name() string { return "recon" }

func find(title string, sev model.Severity, evidence, why, fix string) model.Finding {
	return model.Finding{Module: "recon", Title: title, Severity: sev, Evidence: evidence, Why: why, Fix: fix}
}

// isDomain indica si el host es un nombre con al menos un punto (no IP).
func isDomain(t scanner.Target) bool {
	return !t.IsIP() && strings.Contains(t.Host, ".")
}

func (m *Module) Scan(ctx context.Context, t scanner.Target, env *scanner.Env) ([]model.Finding, error) {
	var out []model.Finding

	if !isDomain(t) {
		out = append(out, find("Recon de dominio no aplica a este objetivo", model.SevInfo,
			"Objetivo: "+t.Host,
			"El reconocimiento de DNS, WHOIS y subdominios necesita un nombre de dominio público.",
			"Usa un dominio completo (por ejemplo ejemplo.com) para este módulo."))
		if addrs, err := m.R.LookupHost(ctx, t.Host); err == nil && len(addrs) > 0 {
			out = append(out, find("Resolución DNS", model.SevInfo, t.Host+" → "+strings.Join(addrs, ", "), "Informativo.", "Sin acción necesaria."))
		}
		return out, nil
	}

	out = append(out, m.dnsRecords(ctx, t.Host)...)
	out = append(out, m.mailPolicy(ctx, t.Host)...)
	out = append(out, m.whois(ctx, t.Host)...)

	subs := map[string]string{}
	for _, s := range m.certTransparency(ctx, t.Host, &out) {
		subs[s] = "CT"
	}
	for _, s := range m.dictionary(ctx, t.Host, &out) {
		if _, ok := subs[s]; !ok {
			subs[s] = "DNS"
		}
	}
	out = append(out, subdomainFindings(subs)...)

	out = append(out, m.axfr(ctx, t.Host, env)...)
	return out, nil
}

var sensitive = []string{"dev", "test", "staging", "stage", "qa", "admin", "internal", "intranet", "vpn", "jenkins", "git", "gitlab", "grafana", "kibana", "phpmyadmin", "db", "backup", "old"}

func isSensitive(label string) bool {
	for _, s := range sensitive {
		if label == s || strings.HasPrefix(label, s+"-") || strings.HasPrefix(label, s+".") || strings.HasSuffix(label, "-"+s) {
			return true
		}
	}
	return false
}

// subdomainFindings resume los subdominios y marca los potencialmente sensibles.
func subdomainFindings(subs map[string]string) []model.Finding {
	if len(subs) == 0 {
		return nil
	}
	names := make([]string, 0, len(subs))
	for s := range subs {
		names = append(names, s)
	}
	sort.Strings(names)

	var out []model.Finding
	var lines, hot []string
	for _, n := range names {
		lines = append(lines, fmt.Sprintf("%s (%s)", n, subs[n]))
		if isSensitive(strings.SplitN(n, ".", 2)[0]) {
			hot = append(hot, n)
		}
	}
	shown := lines
	if len(shown) > 100 {
		shown = append(shown[:100:100], fmt.Sprintf("… y %d más", len(lines)-100))
	}
	out = append(out, find(fmt.Sprintf("%d subdominios descubiertos", len(names)), model.SevInfo,
		strings.Join(shown, "\n"),
		"Cada subdominio es superficie de ataque adicional. Descubrirlo no te autoriza a escanearlo: debe estar en la allowlist.",
		"Revisa que todos sean intencionales y estén mantenidos; da de baja los que no uses."))
	if len(hot) > 0 {
		out = append(out, find("Subdominios de aspecto sensible", model.SevLow, strings.Join(hot, "\n"),
			"Nombres como dev, staging, admin o vpn suelen apuntar a entornos menos protegidos que producción.",
			"Restringe su acceso (VPN, allowlist de IP, autenticación) o retíralos de internet."))
	}
	return out
}
