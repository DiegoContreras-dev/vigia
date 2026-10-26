package report

import (
	"errors"
	"testing"

	"vigia/internal/model"
)

func scanWith(id, target string, mods []string, fs ...model.Finding) model.Scan {
	return model.Scan{ID: id, Target: target, Modules: mods, Status: model.StatusDone, Findings: fs}
}

func fnd(mod, title string, sev model.Severity) model.Finding {
	return model.Finding{Module: mod, Title: title, Severity: sev}
}

func titlesOf(fs []model.Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Title)
	}
	return out
}

func TestDiffClasificaNuevosResueltosYPersistentes(t *testing.T) {
	base := scanWith("a", "x.cl", []string{"web", "ports"},
		fnd("web", ".env expuesto", model.SevCritical),
		fnd("web", "Falta CSP", model.SevMedium),
		fnd("ports", "Puerto 23 expuesto", model.SevHigh))
	cur := scanWith("b", "X.cl ", []string{"web", "ports"},
		fnd("web", "Falta CSP", model.SevMedium),
		fnd("ports", "Puerto 23 expuesto", model.SevHigh),
		fnd("ports", "Puerto 6379 expuesto", model.SevHigh))

	d, err := Diff(base, cur)
	if err != nil {
		t.Fatal(err)
	}
	if got := titlesOf(d.Resolved); len(got) != 1 || got[0] != ".env expuesto" {
		t.Errorf("resueltos: %v", got)
	}
	if got := titlesOf(d.New); len(got) != 1 || got[0] != "Puerto 6379 expuesto" {
		t.Errorf("nuevos: %v", got)
	}
	if len(d.Persistent) != 2 {
		t.Errorf("persistentes: %v", titlesOf(d.Persistent))
	}
	if d.Counts["new"] != 1 || d.Counts["resolved"] != 1 || d.Counts["persistent"] != 2 {
		t.Errorf("conteos: %v", d.Counts)
	}
}

// Si un módulo solo corrió en uno de los escaneos, sus hallazgos no deben
// aparecer como «resueltos» ni como «nuevos»: simplemente no se compararon.
func TestDiffSoloComparaModulosEnComun(t *testing.T) {
	base := scanWith("a", "x.cl", []string{"web", "ports"},
		fnd("web", "Falta CSP", model.SevMedium),
		fnd("ports", "Puerto 23 expuesto", model.SevHigh))
	cur := scanWith("b", "x.cl", []string{"web"})

	d, err := Diff(base, cur)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Modules) != 1 || d.Modules[0] != "web" {
		t.Errorf("módulos comparados: %v", d.Modules)
	}
	if got := titlesOf(d.Resolved); len(got) != 1 || got[0] != "Falta CSP" {
		t.Errorf("solo web debía compararse; resueltos: %v", got)
	}
}

func TestDiffRechazos(t *testing.T) {
	ok := scanWith("a", "x.cl", []string{"web"})
	cases := map[string][2]model.Scan{
		"otro objetivo": {ok, scanWith("b", "y.cl", []string{"web"})},
		"mismo escaneo": {ok, ok},
		"sin módulos":   {ok, scanWith("b", "x.cl", []string{"ports"})},
		"no terminado": {ok, func() model.Scan {
			s := scanWith("b", "x.cl", []string{"web"})
			s.Status = model.StatusRunning
			return s
		}()},
	}
	for name, c := range cases {
		if _, err := Diff(c[0], c[1]); !errors.Is(err, ErrDiff) {
			t.Errorf("%s: error %v", name, err)
		}
	}
}
