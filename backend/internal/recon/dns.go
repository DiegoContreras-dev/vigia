package recon

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"sort"
	"strings"

	"vigia/internal/model"
)

// dnsRecords lista los registros A/AAAA, MX, NS, TXT y CNAME.
func (m *Module) dnsRecords(ctx context.Context, host string) []model.Finding {
	var lines []string
	if a, err := m.R.LookupHost(ctx, host); err == nil {
		sort.Strings(a)
		lines = append(lines, "A/AAAA: "+strings.Join(a, ", "))
	}
	if mx, err := m.R.LookupMX(ctx, host); err == nil {
		if !receivesMail(mx) {
			lines = append(lines, "MX: ninguno (MX nulo, RFC 7505: el dominio declara que no recibe correo)")
		} else {
			var s []string
			for _, r := range mx {
				s = append(s, fmt.Sprintf("%s (prio %d)", strings.TrimSuffix(r.Host, "."), r.Pref))
			}
			lines = append(lines, "MX: "+strings.Join(s, ", "))
		}
	}
	if ns, err := m.R.LookupNS(ctx, host); err == nil {
		var s []string
		for _, r := range ns {
			s = append(s, strings.TrimSuffix(r.Host, "."))
		}
		sort.Strings(s)
		lines = append(lines, "NS: "+strings.Join(s, ", "))
	}
	if txt, err := m.R.LookupTXT(ctx, host); err == nil {
		for _, r := range txt {
			lines = append(lines, "TXT: "+r)
		}
	}
	if c, err := m.R.LookupCNAME(ctx, host); err == nil && strings.TrimSuffix(c, ".") != host {
		lines = append(lines, "CNAME: "+strings.TrimSuffix(c, "."))
	}
	if len(lines) == 0 {
		return []model.Finding{find("Sin registros DNS", model.SevInfo, host+" no devolvió registros.",
			"El dominio no resuelve o no existe.", "Verifica que el nombre esté bien escrito.")}
	}
	return []model.Finding{find("Registros DNS", model.SevInfo, strings.Join(lines, "\n"),
		"Muestra cómo está montada la infraestructura pública del dominio.", "Sin acción necesaria.")}
}

func txtRecords(ctx context.Context, m *Module, name string) []string {
	r, err := m.R.LookupTXT(ctx, name)
	if err != nil {
		return nil
	}
	return r
}

// mailPolicy evalúa SPF y DMARC, solo si el dominio recibe correo (tiene MX).
func (m *Module) mailPolicy(ctx context.Context, host string) []model.Finding {
	mx, err := m.R.LookupMX(ctx, host)
	if err != nil || !receivesMail(mx) {
		return nil
	}
	var spf, dmarc string
	for _, r := range txtRecords(ctx, m, host) {
		if strings.HasPrefix(strings.ToLower(r), "v=spf1") {
			spf = r
		}
	}
	for _, r := range txtRecords(ctx, m, "_dmarc."+host) {
		if strings.HasPrefix(strings.ToLower(r), "v=dmarc1") {
			dmarc = r
		}
	}
	return evalMail(spf, dmarc)
}

// receivesMail es falso si no hay MX o si solo hay un MX nulo (host "."), con
// el que un dominio declara explícitamente que no recibe correo (RFC 7505).
func receivesMail(mx []*net.MX) bool {
	for _, r := range mx {
		if h := strings.TrimSuffix(r.Host, "."); h != "" {
			return true
		}
	}
	return false
}

// evalMail es la parte pura de la evaluación, separada para poder probarla.
func evalMail(spf, dmarc string) []model.Finding {
	var out []model.Finding
	switch {
	case spf == "":
		out = append(out, find("Falta registro SPF", model.SevMedium, "Sin TXT v=spf1.",
			"Cualquiera puede enviar correo haciéndose pasar por este dominio (suplantación).",
			"Publica un SPF, por ejemplo: v=spf1 mx -all."))
	case strings.Contains(strings.ToLower(spf), "+all"):
		out = append(out, find("SPF permite a cualquiera (+all)", model.SevHigh, spf,
			"Con +all el registro autoriza a todo el mundo a enviar correo en nombre del dominio.",
			"Cambia +all por -all (o ~all mientras ajustas)."))
	case strings.Contains(strings.ToLower(spf), "?all"):
		out = append(out, find("SPF neutral (?all)", model.SevLow, spf,
			"?all no da ninguna protección real contra suplantación.", "Usa -all o ~all."))
	}
	switch {
	case dmarc == "":
		out = append(out, find("Falta registro DMARC", model.SevMedium, "Sin TXT en _dmarc.",
			"Sin DMARC los receptores no saben qué hacer con correos que fallan SPF/DKIM.",
			"Publica _dmarc con v=DMARC1; p=quarantine; rua=mailto:tu@correo."))
	case strings.Contains(strings.ReplaceAll(strings.ToLower(dmarc), " ", ""), "p=none"):
		out = append(out, find("DMARC en modo p=none", model.SevLow, dmarc,
			"p=none solo monitorea; no bloquea correos suplantados.", "Sube a p=quarantine o p=reject cuando los reportes estén limpios."))
	}
	return out
}

var dictionary = []string{
	"www", "mail", "smtp", "imap", "pop", "webmail", "ftp", "sftp", "api", "app", "dev", "test", "staging", "stage", "qa",
	"admin", "portal", "intranet", "internal", "vpn", "remote", "git", "gitlab", "jenkins", "ci", "grafana", "kibana",
	"db", "backup", "old", "blog", "shop", "cdn", "static", "assets", "ns1", "ns2", "docs", "status", "beta", "demo",
}

func randLabel() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return "vigia-" + hex.EncodeToString(b)
}

// dictionary resuelve una lista fija de subdominios comunes. Si el dominio
// tiene un comodín DNS (todo resuelve), se omite para evitar ruido.
func (m *Module) dictionary(ctx context.Context, host string, out *[]model.Finding) []string {
	if a, err := m.R.LookupHost(ctx, randLabel()+"."+host); err == nil && len(a) > 0 {
		*out = append(*out, find("Comodín DNS detectado", model.SevInfo,
			"Un subdominio inexistente aleatorio resolvió a "+strings.Join(a, ", "),
			"Con un comodín, cualquier nombre resuelve, así que la búsqueda por diccionario no es fiable.",
			"Sin acción necesaria; solo limita la información que se puede obtener."))
		return nil
	}
	var found []string
	for _, w := range dictionary {
		if ctx.Err() != nil {
			break
		}
		name := w + "." + host
		if a, err := m.R.LookupHost(ctx, name); err == nil && len(a) > 0 {
			found = append(found, name)
		}
	}
	return found
}
