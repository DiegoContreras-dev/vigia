package report

import (
	"strings"
	"testing"
	"time"

	"vigia/internal/model"
)

func TestMarkdown(t *testing.T) {
	now := time.Now()
	s := model.Scan{ID: "abc", Target: "ejemplo.test", Modules: []string{"web"}, Status: "done", CreatedAt: now, FinishedAt: &now,
		Findings: []model.Finding{
			{Module: "web", Title: "Falta CSP", Severity: model.SevMedium, Evidence: "ev```rompe", Why: "porque", Fix: "arreglo"},
			{Module: "web", Title: ".env", Severity: model.SevCritical, Evidence: "APP=1", Why: "w", Fix: "f"},
		}}
	md := Markdown(s)
	for _, want := range []string{"# Reporte de escaneo — ejemplo.test", "| Crítica | 1 |", "| Media | 1 |", "| Alta | 0 |", "## Severidad crítica", "### 1. .env", "### 2. Falta CSP", "Cómo corregirlo:** arreglo"} {
		if !strings.Contains(md, want) {
			t.Errorf("falta %q en:\n%s", want, md)
		}
	}
	if strings.Index(md, "Severidad crítica") > strings.Index(md, "Severidad media") {
		t.Error("las severidades deben ir de mayor a menor")
	}
	if strings.Count(md, "```") != 2*2 {
		t.Errorf("la evidencia no debe poder cerrar el bloque de código: %q", md)
	}
}

func TestMarkdownEmpty(t *testing.T) {
	md := Markdown(model.Scan{ID: "x", Target: "t", Status: "done", CreatedAt: time.Now()})
	if !strings.Contains(md, "No hay hallazgos.") {
		t.Error(md)
	}
}
