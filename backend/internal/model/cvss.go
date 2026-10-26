package model

import (
	"fmt"
	"math"
	"strings"
)

// Score calcula la puntuación base de un vector CVSS v3.1
// ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", con o sin el prefijo "CVSS:3.1/").
func Score(vector string) (float64, error) {
	m := map[string]string{}
	for _, part := range strings.Split(strings.TrimPrefix(vector, "CVSS:3.1/"), "/") {
		k, v, ok := strings.Cut(part, ":")
		if !ok {
			return 0, fmt.Errorf("vector CVSS inválido: %q", vector)
		}
		m[k] = v
	}
	pick := func(key string, table map[string]float64) (float64, error) {
		v, ok := table[m[key]]
		if !ok {
			return 0, fmt.Errorf("vector CVSS %q: métrica %s inválida o ausente", vector, key)
		}
		return v, nil
	}
	changed := m["S"] == "C"
	if m["S"] != "C" && m["S"] != "U" {
		return 0, fmt.Errorf("vector CVSS %q: métrica S inválida o ausente", vector)
	}
	pr := map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
	if changed {
		pr = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.5}
	}
	cia := map[string]float64{"H": 0.56, "L": 0.22, "N": 0}

	av, err := pick("AV", map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2})
	if err != nil {
		return 0, err
	}
	ac, err := pick("AC", map[string]float64{"L": 0.77, "H": 0.44})
	if err != nil {
		return 0, err
	}
	prv, err := pick("PR", pr)
	if err != nil {
		return 0, err
	}
	ui, err := pick("UI", map[string]float64{"N": 0.85, "R": 0.62})
	if err != nil {
		return 0, err
	}
	c, err := pick("C", cia)
	if err != nil {
		return 0, err
	}
	i, err := pick("I", cia)
	if err != nil {
		return 0, err
	}
	a, err := pick("A", cia)
	if err != nil {
		return 0, err
	}

	iss := 1 - (1-c)*(1-i)*(1-a)
	var impact float64
	if changed {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	} else {
		impact = 6.42 * iss
	}
	if impact <= 0 {
		return 0, nil
	}
	expl := 8.22 * av * ac * prv * ui
	if changed {
		return roundUp(math.Min(1.08*(impact+expl), 10)), nil
	}
	return roundUp(math.Min(impact+expl, 10)), nil
}

// roundUp es el "Roundup" de la especificación CVSS v3.1 (apéndice A).
func roundUp(x float64) float64 {
	n := int(math.Round(x * 100000))
	if n%10000 == 0 {
		return float64(n) / 100000
	}
	return float64(n/10000+1) / 10
}

// SeverityFromScore traduce una puntuación a la escala cualitativa de CVSS v3.1.
func SeverityFromScore(score float64) Severity {
	switch {
	case score >= 9.0:
		return SevCritical
	case score >= 7.0:
		return SevHigh
	case score >= 4.0:
		return SevMedium
	case score > 0:
		return SevLow
	}
	return SevInfo
}

const (
	vExposeSecrets = "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
	vExposeData    = "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
	vInfoLeak      = "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
	vSpoof         = "AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N"
	vSpoofPartial  = "AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N"
	vCredCORS      = "AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N"
	vExpiredCert   = "AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N"
	vExpiringCert  = "AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:L"
	vNoCSP         = "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N"
	vWeakDMARC     = "AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N"
)

// vectors son los hallazgos con vector propio. Su severidad sale de la
// puntuación, no de la regla fija con que los emite cada módulo.
var vectors = map[string]string{
	"Repositorio .git expuesto":                      vExposeSecrets,
	"Archivo .env accesible":                         vExposeSecrets,
	"Copia de wp-config.php accesible":               vExposeSecrets,
	"Volcado SQL accesible":                          vExposeSecrets,
	"Configuración de .git expuesta":                 vExposeData,
	"Archivo .htpasswd accesible":                    vExposeData,
	"Copia de configuración accesible":               vExposeData,
	"Respaldo comprimido accesible":                  vExposeData,
	"Transferencia de zona (AXFR) permitida":         vInfoLeak,
	"Certificado TLS expirado":                       vExpiredCert,
	"Certificado TLS a punto de expirar":             vExpiringCert,
	"Certificado TLS expira pronto":                  vExpiringCert,
	"CORS refleja cualquier origen con credenciales": vCredCORS,
	"SPF permite a cualquiera (+all)":                vSpoof,
	"Falta registro SPF":                             vSpoofPartial,
	"Falta registro DMARC":                           vSpoofPartial,
	"DMARC en modo p=none":                           vWeakDMARC,
	"Falta Content-Security-Policy":                  vNoCSP,
}

// Los demás hallazgos reciben un vector representativo de su severidad. Es una
// estimación: no considera el contexto del cliente y se marca como tal.
var defaultVector = map[Severity]string{
	SevCritical: "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
	SevHigh:     "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
	SevMedium:   "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
	SevLow:      "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
}

// ApplyCVSS rellena CVSS, Vector y CVSSEstimated. Con vector propio, la
// severidad pasa a ser la que corresponde a la puntuación.
func ApplyCVSS(f *Finding) {
	if v, ok := vectors[f.Title]; ok {
		if score, err := Score(v); err == nil {
			f.CVSS, f.Vector, f.CVSSEstimated = score, "CVSS:3.1/"+v, false
			f.Severity = SeverityFromScore(score)
			return
		}
	}
	if f.Severity == SevInfo {
		f.CVSS, f.Vector, f.CVSSEstimated = 0, "", false
		return
	}
	v := defaultVector[f.Severity]
	score, err := Score(v)
	if v == "" || err != nil {
		return
	}
	f.CVSS, f.Vector, f.CVSSEstimated = score, "CVSS:3.1/"+v, true
}
