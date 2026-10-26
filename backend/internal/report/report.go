// Package report genera el reporte de un escaneo en Markdown.
package report

import (
	"fmt"
	"strings"
	"time"

	"vigia/internal/model"
)

var sevLabel = map[model.Severity]string{
	model.SevCritical: "Crítica", model.SevHigh: "Alta", model.SevMedium: "Media", model.SevLow: "Baja", model.SevInfo: "Informativa",
}

// fence evita que la evidencia cierre el bloque de código.
func fence(s string) string { return strings.ReplaceAll(s, "```", "'''") }

func Markdown(s model.Scan) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Reporte de escaneo — %s\n\n", s.Target)
	fmt.Fprintf(&b, "- **ID:** `%s`\n- **Módulos:** %s\n- **Estado:** %s\n- **Creado:** %s\n",
		s.ID, strings.Join(s.Modules, ", "), s.Status, s.CreatedAt.Format(time.RFC3339))
	if s.FinishedAt != nil {
		fmt.Fprintf(&b, "- **Finalizado:** %s\n", s.FinishedAt.Format(time.RFC3339))
	}
	if s.Error != "" {
		fmt.Fprintf(&b, "- **Error:** %s\n", s.Error)
	}
	if a := s.Authorization; a != nil {
		fmt.Fprintf(&b, "- **Autorización:** %s — firma %s (%s)\n- **Alcance autorizado:** %s\n- **Vigencia:** %s al %s\n",
			a.Client, a.SignerName, a.SignerRole, a.Scope, a.ValidFrom.Format("2006-01-02"), a.ValidUntil.Format("2006-01-02"))
		if a.DocumentRef != "" {
			fmt.Fprintf(&b, "- **Documento:** %s\n", a.DocumentRef)
		}
		b.WriteString("\n")
	} else {
		b.WriteString("- **Autorización:** objetivo propio (laboratorio o equipo local); no requiere autorización de un tercero.\n\n")
	}

	s.ComputeCounts()
	b.WriteString("## Resumen\n\n| Severidad | Hallazgos |\n|---|---|\n")
	for _, sev := range model.Severities {
		fmt.Fprintf(&b, "| %s | %d |\n", sevLabel[sev], s.Counts[string(sev)])
	}
	b.WriteString("\n")

	if len(s.Findings) == 0 {
		b.WriteString("No hay hallazgos.\n")
		return b.String()
	}
	n := 0
	for _, sev := range model.Severities {
		var group []model.Finding
		for _, f := range s.Findings {
			if f.Severity == sev {
				group = append(group, f)
			}
		}
		if len(group) == 0 {
			continue
		}
		fmt.Fprintf(&b, "## Severidad %s\n\n", strings.ToLower(sevLabel[sev]))
		for _, f := range group {
			n++
			fmt.Fprintf(&b, "### %d. %s\n\n- **Módulo:** %s\n", n, f.Title, f.Module)
			if f.Vector != "" {
				fmt.Fprintf(&b, "- **CVSS v3.1:** %.1f%s — `%s`\n", f.CVSS, estimatedMark(f), f.Vector)
			}
			fmt.Fprintf(&b, "- **Por qué importa:** %s\n- **Cómo corregirlo:** %s\n\n", f.Why, f.Fix)
			if f.Evidence != "" {
				fmt.Fprintf(&b, "**Evidencia**\n\n```\n%s\n```\n\n", fence(f.Evidence))
			}
		}
	}
	return b.String()
}

// estimatedMark avisa que el puntaje es representativo de la severidad y no
// uno calculado para este tipo de hallazgo.
func estimatedMark(f model.Finding) string {
	if f.CVSSEstimated {
		return " (estimado)"
	}
	return ""
}
