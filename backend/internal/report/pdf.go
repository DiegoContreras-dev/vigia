package report

import (
	"bytes"
	"fmt"
	"strings"
	"time"

	"github.com/go-pdf/fpdf"

	"vigia/internal/model"
)

type rgb struct{ r, g, b int }

var sevColor = map[model.Severity]rgb{
	model.SevCritical: {183, 28, 28},
	model.SevHigh:     {230, 81, 0},
	model.SevMedium:   {196, 133, 0},
	model.SevLow:      {21, 101, 192},
	model.SevInfo:     {96, 125, 139},
}

var (
	navy  = rgb{18, 32, 56}
	ink   = rgb{33, 37, 41}
	muted = rgb{108, 117, 125}
	rule  = rgb{222, 226, 230}
	wash  = rgb{244, 246, 248}
)

const maxEvidenceChars = 1200

var statusLabel = map[string]string{
	model.StatusDone: "Terminado", model.StatusFailed: "Fallido",
	model.StatusRunning: "En ejecución", model.StatusQueued: "En cola",
}

// moduleInfo describe, en lenguaje llano, qué revisó cada módulo.
var moduleInfo = map[string]string{
	"web":   "Seguridad web: cabeceras, TLS, cookies, CORS, tecnologías expuestas y rutas sensibles conocidas. Solo peticiones GET/HEAD.",
	"recon": "Reconocimiento: DNS, WHOIS, subdominios, SPF/DMARC y transferencia de zona.",
	"ports": "Puertos: conexiones TCP para detectar servicios expuestos y sus banners.",
}

// PDF genera el informe formal de un escaneo.
func PDF(s model.Scan) ([]byte, error) {
	s.ComputeCounts()
	pdf := fpdf.New("P", "mm", "A4", "")
	pdf.SetTitle("Informe de seguridad - "+s.Target, true)
	pdf.SetAuthor("Vigía", true)
	pdf.SetMargins(18, 18, 18)
	pdf.SetAutoPageBreak(true, 20)
	pdf.AliasNbPages("")
	tr := pdf.UnicodeTranslatorFromDescriptor("")
	txt := func(v string) string { return tr(sanitize(v)) }

	cover := true
	pdf.SetFooterFunc(func() {
		if cover {
			return
		}
		pdf.SetY(-14)
		pdf.SetFont("Helvetica", "", 8)
		color(pdf, muted)
		pdf.CellFormat(0, 5, txt("Vigía · Informe confidencial · "+s.Target), "", 0, "L", false, 0, "")
		pdf.CellFormat(0, 5, txt(fmt.Sprintf("Página %d de {nb}", pdf.PageNo())), "", 0, "R", false, 0, "")
	})

	// ---- Portada ----
	pdf.AddPage()
	fill(pdf, navy)
	pdf.Rect(0, 0, 210, 86, "F")
	pdf.SetXY(18, 28)
	pdf.SetFont("Helvetica", "B", 10)
	pdf.SetTextColor(160, 190, 230)
	pdf.CellFormat(0, 6, txt("VIGÍA · REVISIÓN DE SEGURIDAD"), "", 1, "L", false, 0, "")
	pdf.SetX(18)
	pdf.SetFont("Helvetica", "B", 28)
	pdf.SetTextColor(255, 255, 255)
	pdf.MultiCell(174, 12, txt("Informe de seguridad"), "", "L", false)
	pdf.SetX(18)
	pdf.SetFont("Helvetica", "", 15)
	pdf.MultiCell(174, 8, txt(s.Target), "", "L", false)

	pdf.SetY(100)
	color(pdf, ink)
	kv := func(k, v string) {
		pdf.SetX(18)
		pdf.SetFont("Helvetica", "B", 10)
		color(pdf, muted)
		pdf.CellFormat(42, 7, txt(k), "", 0, "L", false, 0, "")
		pdf.SetFont("Helvetica", "", 10)
		color(pdf, ink)
		pdf.MultiCell(132, 7, txt(v), "", "L", false)
	}
	kv("Objetivo", s.Target)
	kv("Fecha del escaneo", when(s.StartedAt, s.CreatedAt))
	kv("Módulos", strings.Join(s.Modules, ", "))
	kv("Estado", statusLabel[s.Status])
	kv("ID del escaneo", s.ID)

	pdf.Ln(8)
	section(pdf, txt, "Autorización y alcance")
	authBlock(pdf, txt, s)

	pdf.SetY(-34)
	pdf.SetX(18)
	pdf.SetFont("Helvetica", "I", 8.5)
	color(pdf, muted)
	pdf.MultiCell(174, 4.5, txt("Documento confidencial. Es una revisión automatizada de configuración y exposición: no es una prueba de penetración ni certifica que el sistema sea seguro."), "", "L", false)

	// ---- Resumen ejecutivo ----
	cover = false
	pdf.AddPage()
	section(pdf, txt, "Resumen ejecutivo")
	pdf.SetFont("Helvetica", "", 10.5)
	color(pdf, ink)
	pdf.MultiCell(174, 5.8, txt(summaryText(s)), "", "L", false)
	pdf.Ln(4)
	severityBars(pdf, txt, s)
	pdf.Ln(4)
	topFindings(pdf, txt, s)

	// ---- Alcance y metodología ----
	pdf.Ln(4)
	section(pdf, txt, "Alcance y metodología")
	pdf.SetFont("Helvetica", "", 10)
	color(pdf, ink)
	for _, m := range s.Modules {
		if d, ok := moduleInfo[m]; ok {
			pdf.SetX(18)
			pdf.MultiCell(174, 5.4, txt("• "+d), "", "L", false)
		}
	}
	pdf.Ln(1)
	pdf.SetFont("Helvetica", "", 9.5)
	color(pdf, muted)
	pdf.MultiCell(174, 5, txt("La puntuación CVSS v3.1 indicada en cada hallazgo es una estimación base hecha por Vigía; no considera el contexto del cliente. Las puntuaciones marcadas como «estimado» usan un vector representativo de su severidad. Que un problema no aparezca no significa que no exista."), "", "L", false)

	// ---- Detalle ----
	pdf.AddPage()
	section(pdf, txt, "Detalle de hallazgos")
	if len(s.Findings) == 0 {
		pdf.SetFont("Helvetica", "", 10.5)
		color(pdf, ink)
		pdf.MultiCell(174, 6, txt("No se registraron hallazgos."), "", "L", false)
	}
	for i, f := range s.Findings {
		finding(pdf, txt, i+1, f)
	}

	var buf bytes.Buffer
	if err := pdf.Output(&buf); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func color(p *fpdf.Fpdf, c rgb) { p.SetTextColor(c.r, c.g, c.b) }
func fill(p *fpdf.Fpdf, c rgb)  { p.SetFillColor(c.r, c.g, c.b) }

// sanitize reemplaza lo que las fuentes base (cp1252) no pueden dibujar.
func sanitize(s string) string {
	return strings.NewReplacer(
		"→", "->", "←", "<-", "≠", "!=", "≤", "<=", "≥", ">=", "✓", "ok", "✗", "x",
		"\t", "    ", "\r", "",
	).Replace(s)
}

func when(a *time.Time, fallback time.Time) string {
	t := fallback
	if a != nil {
		t = *a
	}
	return t.Local().Format("02-01-2006 15:04 MST")
}

func section(p *fpdf.Fpdf, txt func(string) string, title string) {
	p.SetX(18)
	p.SetFont("Helvetica", "B", 14)
	color(p, navy)
	p.CellFormat(0, 8, txt(title), "", 1, "L", false, 0, "")
	p.SetDrawColor(rule.r, rule.g, rule.b)
	p.Line(18, p.GetY(), 192, p.GetY())
	p.Ln(4)
}

func authBlock(p *fpdf.Fpdf, txt func(string) string, s model.Scan) {
	row := func(k, v string) {
		p.SetX(18)
		p.SetFont("Helvetica", "B", 9.5)
		color(p, muted)
		p.CellFormat(42, 6, txt(k), "", 0, "L", false, 0, "")
		p.SetFont("Helvetica", "", 9.5)
		color(p, ink)
		p.MultiCell(132, 6, txt(v), "", "L", false)
	}
	a := s.Authorization
	if a == nil {
		p.SetX(18)
		p.SetFont("Helvetica", "", 9.5)
		color(p, ink)
		p.MultiCell(174, 5.5, txt("Objetivo propio (laboratorio o equipo local): no requiere autorización de un tercero."), "", "L", false)
		return
	}
	row("Cliente", a.Client)
	row("Autoriza", fmt.Sprintf("%s (%s)", a.SignerName, a.SignerRole))
	row("Alcance autorizado", a.Scope)
	row("Vigencia", a.ValidFrom.Format("02-01-2006")+" al "+a.ValidUntil.Format("02-01-2006"))
	if a.DocumentRef != "" {
		row("Documento", a.DocumentRef)
	}
}

func summaryText(s model.Scan) string {
	total := len(s.Findings)
	if total == 0 {
		return fmt.Sprintf("Vigía revisó %s con los módulos %s y no registró hallazgos.", s.Target, strings.Join(s.Modules, ", "))
	}
	var parts []string
	for _, sev := range model.Severities {
		if n := s.Counts[string(sev)]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, strings.ToLower(sevLabel[sev])+plural(n)))
		}
	}
	msg := fmt.Sprintf("Vigía revisó %s con los módulos %s y registró %d hallazgos: %s.", s.Target, strings.Join(s.Modules, ", "), total, strings.Join(parts, ", "))
	switch {
	case s.Counts["critical"] > 0:
		msg += " Hay problemas críticos que conviene corregir de inmediato."
	case s.Counts["high"] > 0:
		msg += " Hay problemas de severidad alta que conviene priorizar."
	default:
		msg += " No se detectaron problemas críticos ni altos."
	}
	return msg
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// severityBars dibuja una barra horizontal por severidad, proporcional al mayor conteo.
func severityBars(p *fpdf.Fpdf, txt func(string) string, s model.Scan) {
	max := 1
	for _, sev := range model.Severities {
		if n := s.Counts[string(sev)]; n > max {
			max = n
		}
	}
	for _, sev := range model.Severities {
		n := s.Counts[string(sev)]
		y := p.GetY()
		p.SetXY(18, y)
		p.SetFont("Helvetica", "", 9.5)
		color(p, ink)
		p.CellFormat(30, 6, txt(sevLabel[sev]), "", 0, "L", false, 0, "")
		fill(p, wash)
		p.Rect(50, y+1, 110, 4, "F")
		if n > 0 {
			c := sevColor[sev]
			fill(p, c)
			p.Rect(50, y+1, 110*float64(n)/float64(max), 4, "F")
		}
		p.SetXY(164, y)
		p.SetFont("Helvetica", "B", 9.5)
		p.CellFormat(28, 6, fmt.Sprintf("%d", n), "", 1, "L", false, 0, "")
	}
}

// topFindings lista los cinco hallazgos más graves por puntuación.
func topFindings(p *fpdf.Fpdf, txt func(string) string, s model.Scan) {
	if len(s.Findings) == 0 {
		return
	}
	p.SetX(18)
	p.SetFont("Helvetica", "B", 11)
	color(p, navy)
	p.CellFormat(0, 7, txt("Prioridades"), "", 1, "L", false, 0, "")
	n := len(s.Findings)
	if n > 5 {
		n = 5
	}
	for _, f := range s.Findings[:n] {
		y := p.GetY()
		pill(p, txt, f.Severity, 18, y+0.8)
		p.SetXY(46, y)
		p.SetFont("Helvetica", "", 9.5)
		color(p, ink)
		p.CellFormat(128, 6, txt(clip(f.Title, 70)), "", 0, "L", false, 0, "")
		if f.Vector != "" {
			p.CellFormat(18, 6, fmt.Sprintf("%.1f", f.CVSS), "", 0, "R", false, 0, "")
		}
		p.Ln(7)
	}
}

func pill(p *fpdf.Fpdf, txt func(string) string, sev model.Severity, x, y float64) {
	c := sevColor[sev]
	fill(p, c)
	p.RoundedRect(x, y, 25, 4.8, 1.2, "1234", "F")
	p.SetXY(x, y)
	p.SetFont("Helvetica", "B", 7.5)
	p.SetTextColor(255, 255, 255)
	p.CellFormat(25, 4.8, txt(strings.ToUpper(sevLabel[sev])), "", 0, "C", false, 0, "")
}

func clip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

func finding(p *fpdf.Fpdf, txt func(string) string, n int, f model.Finding) {
	if p.GetY() > 225 {
		p.AddPage()
	}
	y := p.GetY()
	pill(p, txt, f.Severity, 18, y+0.6)
	p.SetXY(46, y)
	p.SetFont("Helvetica", "B", 11)
	color(p, ink)
	p.MultiCell(146, 6, txt(fmt.Sprintf("%d. %s", n, f.Title)), "", "L", false)

	p.SetX(18)
	p.SetFont("Helvetica", "", 8.5)
	color(p, muted)
	meta := "Módulo: " + f.Module
	if f.Vector != "" {
		est := ""
		if f.CVSSEstimated {
			est = " (estimado)"
		}
		meta += fmt.Sprintf("   ·   CVSS v3.1: %.1f%s   ·   %s", f.CVSS, est, strings.TrimPrefix(f.Vector, "CVSS:3.1/"))
	}
	p.MultiCell(174, 4.6, txt(meta), "", "L", false)
	p.Ln(1.5)

	label := func(l, v string) {
		if v == "" {
			return
		}
		p.SetX(18)
		p.SetFont("Helvetica", "B", 9.5)
		color(p, navy)
		p.CellFormat(0, 5.2, txt(l), "", 1, "L", false, 0, "")
		p.SetX(18)
		p.SetFont("Helvetica", "", 9.5)
		color(p, ink)
		p.MultiCell(174, 5, txt(v), "", "L", false)
		p.Ln(1)
	}
	label("Por qué importa", f.Why)
	label("Cómo corregirlo", f.Fix)

	if f.Evidence != "" {
		ev := f.Evidence
		if r := []rune(ev); len(r) > maxEvidenceChars {
			ev = string(r[:maxEvidenceChars]) + "\n[…evidencia recortada]"
		}
		p.SetX(18)
		p.SetFont("Helvetica", "B", 9.5)
		color(p, navy)
		p.CellFormat(0, 5.2, txt("Evidencia"), "", 1, "L", false, 0, "")
		fill(p, wash)
		p.SetX(18)
		p.SetFont("Courier", "", 8)
		color(p, ink)
		p.MultiCell(174, 4.2, txt(ev), "", "L", true)
	}
	p.Ln(3)
	p.SetDrawColor(rule.r, rule.g, rule.b)
	p.Line(18, p.GetY(), 192, p.GetY())
	p.Ln(4)
}
