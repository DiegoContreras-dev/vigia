package report

import (
	"bytes"
	"os"
	"strings"
	"testing"
	"time"

	"vigia/internal/model"
)

func sampleScan() model.Scan {
	now := time.Date(2026, 11, 3, 10, 30, 0, 0, time.UTC)
	fin := now.Add(2 * time.Minute)
	fs := []model.Finding{
		{Module: "web", Title: "Archivo .env accesible", Severity: model.SevCritical,
			Evidence: "GET https://cliente.cl/.env → 200 (contenido verificado)", Why: "Los .env guardan contraseñas y claves.",
			Fix: "Muévelo fuera del directorio público y rota las credenciales."},
		{Module: "ports", Title: "Puerto 6379 (redis) expuesto", Severity: model.SevHigh, Evidence: "6379/tcp  redis  « -NOAUTH »",
			Why: "Redis suele correr sin contraseña.", Fix: "No lo expongas."},
		{Module: "web", Title: "Falta Content-Security-Policy", Severity: model.SevMedium, Evidence: "Cabecera ausente.",
			Why: "Sin CSP un XSS tiene vía libre.", Fix: "Define una política restrictiva."},
		{Module: "recon", Title: "Registros DNS", Severity: model.SevInfo, Evidence: strings.Repeat("A 203.0.113.5 ≈ línea larga de evidencia\n", 80)},
	}
	for i := range fs {
		model.ApplyCVSS(&fs[i])
	}
	return model.Scan{ID: "52cb8646186a5852611859b8", Target: "cliente.cl", Modules: []string{"web", "recon", "ports"},
		Status: model.StatusDone, CreatedAt: now, StartedAt: &now, FinishedAt: &fin, Findings: fs,
		Authorization: &model.Authorization{Client: "Cliente SpA", SignerName: "Ana Pérez", SignerRole: "Gerente de TI",
			Scope: "cliente.cl, *.cliente.cl", ValidFrom: now.Add(-24 * time.Hour), ValidUntil: now.Add(30 * 24 * time.Hour),
			DocumentRef: "Contrato 114/2026"}}
}

func TestPDFGeneraUnDocumentoValido(t *testing.T) {
	b, err := PDF(sampleScan())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(b, []byte("%PDF-")) || !bytes.Contains(b[len(b)-32:], []byte("%%EOF")) {
		t.Fatalf("no parece un PDF: %q…", b[:8])
	}
	if len(b) < 3000 {
		t.Errorf("PDF sospechosamente chico: %d bytes", len(b))
	}
	if out := os.Getenv("VIGIA_PDF_OUT"); out != "" {
		if err := os.WriteFile(out, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPDFCasosBorde(t *testing.T) {
	vacio := model.Scan{ID: "x", Target: "a.cl", Modules: []string{"web"}, Status: model.StatusDone}
	if _, err := PDF(vacio); err != nil {
		t.Errorf("sin hallazgos ni autorización: %v", err)
	}
	raro := sampleScan()
	raro.Target = "ñandú.cl → ✓ ≠ 日本"
	raro.Findings[0].Title = "Título con símbolos ✗ → «comillas» — y 日本語"
	if _, err := PDF(raro); err != nil {
		t.Errorf("caracteres fuera de cp1252: %v", err)
	}
	muchos := sampleScan()
	for i := 0; i < 60; i++ {
		muchos.Findings = append(muchos.Findings, muchos.Findings[2])
	}
	if _, err := PDF(muchos); err != nil {
		t.Errorf("muchos hallazgos: %v", err)
	}
}
